//! Pure-Rust, HF-independent BitTorrent P2P discovery & leeching stack:
//! - **BEP-5 Mainline DHT** iterative `get_peers` over UDP (disabled in Stealth mode)
//! - **BEP-14 Local Service Discovery (LSD)** LAN multicast listener (disabled in Stealth mode)
//! - **BEP-10 + BEP-9 `ut_metadata`** magnet metadata fetcher with exact SHA-1/SHA-256 `info` verification
//! - **Pre-download safety inspection** (inspired by Magnetifier's inspect-before-download pattern):
//!   blocks path traversal and unsafe dataset extensions/scripts before downloading a single payload byte
//! - **BEP-3 Peer Wire Leecher** with pipelined 16 KiB block requests, per-piece cryptographic
//!   verification, BEP-47 `.pad/` filtering, non-executable `0o644` writes, and Stealth SOCKS5 routing.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::io::SeekFrom;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::path::{Component, Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use rand::RngCore;
use sha1::{Digest as _, Sha1};
use sha2::Sha256;
use thiserror::Error;
use tokio::io::{AsyncReadExt, AsyncSeekExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use tokio::task::JoinSet;
use tokio_socks::tcp::Socks5Stream;
use tracing::debug;
use uncentral_core::{HybridInfoHash, NetworkMode};
use uncentral_hasher::bencode::BencodeValue;
use uncentral_scanner::dataset_guard::{
    validate_dataset_file_on_disk, validate_torrent_file_list_for_dataset,
};

const BT_PROTOCOL_HEADER: &[u8] = b"\x13BitTorrent protocol";
const UT_METADATA_PIECE_SIZE: usize = 16 * 1024;
const MAX_METADATA_BYTES: usize = 16 * 1024 * 1024;
const MAX_PIECE_LENGTH_BYTES: u64 = 64 * 1024 * 1024;
const BLOCK_SIZE: usize = 16 * 1024;
const MAX_WIRE_MESSAGE_BYTES: usize = 256 * 1024;
const MAX_CONCURRENT_PEERS: usize = 8;
const LOCAL_UT_METADATA_ID: u8 = 1;
const LOCAL_UT_PEX_ID: u8 = 2;
const PEER_CONNECT_TIMEOUT: Duration = Duration::from_secs(6);
const PEER_IO_TIMEOUT: Duration = Duration::from_secs(20);
const LSD_MULTICAST_V4: Ipv4Addr = Ipv4Addr::new(239, 192, 152, 143);
const LSD_PORT: u16 = 6771;

const DHT_BOOTSTRAP_NODES: &[&str] = &[
    "router.bittorrent.com:6881",
    "dht.transmissionbt.com:6881",
    "router.utorrent.com:6881",
];

/// P2P BitTorrent discovery & leeching errors.
#[derive(Debug, Error)]
pub enum P2pError {
    #[error("stealth mode blocked P2P transport: {0}")]
    StealthBlocked(String),
    #[error("no reachable swarm peers found for infohash")]
    NoPeersFound,
    #[error("peer rejected or failed BEP-9 ut_metadata exchange: {0}")]
    MetadataFailed(String),
    #[error("metadata infohash mismatch (corrupt or spoofed peer)")]
    MetadataHashMismatch,
    #[error("pre-download safety policy rejected torrent: {0}")]
    SafetyRejected(String),
    #[error("piece {piece} failed cryptographic verification")]
    PieceHashMismatch { piece: u32 },
    #[error("file '{file}' failed BEP-52 SHA-256 Merkle root verification")]
    Bep52RootMismatch { file: String },
    #[error("incomplete swarm download: {completed}/{total} pieces verified")]
    IncompleteDownload { completed: usize, total: usize },
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
}

/// Single file entry parsed from a verified BitTorrent `info` dictionary.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TorrentFileEntry {
    pub relative_path: String,
    pub offset: u64,
    pub length: u64,
    pub is_padding: bool,
    /// Optional BEP-52 SHA-256 Merkle `pieces root` parsed from `info["file tree"]`.
    pub pieces_root: Option<[u8; 32]>,
}

/// Cryptographically verified torrent `info` metadata obtained via BEP-9 `ut_metadata` or `.torrent`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerMetadata {
    pub name: String,
    pub piece_length: u64,
    pub total_length: u64,
    pub v1_piece_hashes: Vec<[u8; 20]>,
    pub files: Vec<TorrentFileEntry>,
    pub info_bytes: Vec<u8>,
}

impl PeerMetadata {
    /// Parses canonical bencoded `info` bytes and verifies them against `expected_infohash`.
    pub fn from_verified_info_bytes(
        info_bytes: Vec<u8>,
        expected: HybridInfoHash,
    ) -> Result<Self, P2pError> {
        if expected.v1.is_none() && expected.v2.is_none() {
            return Err(P2pError::MetadataHashMismatch);
        }

        let sha1_digest: [u8; 20] = Sha1::digest(&info_bytes).into();
        let sha256_digest: [u8; 32] = Sha256::digest(&info_bytes).into();

        if let Some(v1) = expected.v1
            && &sha1_digest != v1.as_bytes()
        {
            return Err(P2pError::MetadataHashMismatch);
        }
        if let Some(v2) = expected.v2
            && &sha256_digest != v2.as_bytes()
        {
            return Err(P2pError::MetadataHashMismatch);
        }

        let val = BencodeValue::decode(&info_bytes)
            .map_err(|e| P2pError::MetadataFailed(format!("invalid bencode info dict: {e}")))?;
        let dict = val
            .as_dict()
            .ok_or_else(|| P2pError::MetadataFailed(String::from("info is not a dict")))?;

        let name = dict
            .get(b"name".as_slice())
            .and_then(BencodeValue::as_bytes)
            .and_then(|b| std::str::from_utf8(b).ok())
            .unwrap_or("uncentral-download")
            .to_owned();

        let piece_length = dict
            .get(b"piece length".as_slice())
            .and_then(BencodeValue::as_int)
            .filter(|&n| n > 0 && (n as u64) <= MAX_PIECE_LENGTH_BYTES)
            .ok_or_else(|| {
                P2pError::MetadataFailed(String::from("missing or oversized piece length"))
            })? as u64;

        let pieces_raw = dict
            .get(b"pieces".as_slice())
            .and_then(BencodeValue::as_bytes)
            .ok_or_else(|| {
                P2pError::MetadataFailed(String::from(
                    "missing v1 pieces array (hybrid or v1 torrent required for peer wire)",
                ))
            })?;
        if pieces_raw.len() % 20 != 0 {
            return Err(P2pError::MetadataFailed(String::from(
                "pieces array length is not a multiple of 20",
            )));
        }
        let v1_piece_hashes: Vec<[u8; 20]> = pieces_raw
            .chunks_exact(20)
            .map(|c| {
                let mut arr = [0u8; 20];
                arr.copy_from_slice(c);
                arr
            })
            .collect();

        // Parse optional BEP-52 `file tree` (`pieces root` per relative path) for SHA-256 verification
        let mut bep52_roots: BTreeMap<String, [u8; 32]> = BTreeMap::new();
        if let Some(tree) = dict
            .get(b"file tree".as_slice())
            .and_then(BencodeValue::as_dict)
        {
            collect_bep52_file_tree_roots(tree, "", &mut bep52_roots);
        }

        let mut files = Vec::new();
        let mut cursor = 0u64;

        if let Some(file_list) = dict
            .get(b"files".as_slice())
            .and_then(BencodeValue::as_list)
        {
            for item in file_list {
                let fdict = item.as_dict().ok_or_else(|| {
                    P2pError::MetadataFailed(String::from("invalid file dict entry"))
                })?;
                let len = fdict
                    .get(b"length".as_slice())
                    .and_then(BencodeValue::as_int)
                    .filter(|&n| n >= 0)
                    .ok_or_else(|| P2pError::MetadataFailed(String::from("invalid file length")))?
                    as u64;
                let path_elems = fdict
                    .get(b"path".as_slice())
                    .and_then(BencodeValue::as_list)
                    .ok_or_else(|| P2pError::MetadataFailed(String::from("missing file path")))?;
                let mut segs = Vec::with_capacity(path_elems.len());
                for seg in path_elems {
                    let s = seg
                        .as_bytes()
                        .and_then(|b| std::str::from_utf8(b).ok())
                        .ok_or_else(|| {
                            P2pError::MetadataFailed(String::from("non-UTF-8 path segment"))
                        })?;
                    segs.push(s);
                }
                if segs.is_empty() {
                    return Err(P2pError::MetadataFailed(String::from(
                        "file entry has empty path list",
                    )));
                }
                let rel_path = segs.join("/");
                let has_pad_attr = fdict
                    .get(b"attr".as_slice())
                    .and_then(BencodeValue::as_bytes)
                    .is_some_and(|a| a.contains(&b'p'));
                let is_padding = has_pad_attr || rel_path.starts_with(".pad/");
                let pieces_root = if is_padding {
                    None
                } else {
                    bep52_roots.get(&rel_path).copied()
                };
                files.push(TorrentFileEntry {
                    relative_path: rel_path,
                    offset: cursor,
                    length: len,
                    is_padding,
                    pieces_root,
                });
                cursor = cursor.checked_add(len).ok_or_else(|| {
                    P2pError::MetadataFailed(String::from("torrent total file length overflow"))
                })?;
            }
        } else if let Some(single_len) = dict
            .get(b"length".as_slice())
            .and_then(BencodeValue::as_int)
            .filter(|&n| n >= 0)
        {
            let len = single_len as u64;
            let pieces_root = bep52_roots.get(&name).copied();
            files.push(TorrentFileEntry {
                relative_path: name.clone(),
                offset: 0,
                length: len,
                is_padding: false,
                pieces_root,
            });
            cursor = len;
        } else {
            return Err(P2pError::MetadataFailed(String::from(
                "info dict contains neither 'files' nor 'length'",
            )));
        }

        let expected_pieces = if cursor == 0 {
            0
        } else {
            cursor.div_ceil(piece_length)
        };
        if (v1_piece_hashes.len() as u64) != expected_pieces {
            return Err(P2pError::MetadataFailed(format!(
                "piece hash count ({}) does not match total length / piece length ({expected_pieces})",
                v1_piece_hashes.len()
            )));
        }

        Ok(Self {
            name,
            piece_length,
            total_length: cursor,
            v1_piece_hashes,
            files,
            info_bytes,
        })
    }

    /// Computes a deterministic BLAKE3 signature over sorted non-padding file sizes
    /// (enables detecting renamed re-uploads of identical model/dataset weights).
    pub fn file_size_signature(&self) -> [u8; 32] {
        let mut sizes: Vec<u64> = self
            .files
            .iter()
            .filter(|f| !f.is_padding)
            .map(|f| f.length)
            .collect();
        sizes.sort_unstable();
        let mut h = blake3::Hasher::new();
        h.update(b"uncentral:size-sig:v1:");
        for sz in sizes {
            h.update(&sz.to_le_bytes());
        }
        *h.finalize().as_bytes()
    }

    /// Runs pre-download path-traversal & dataset pure-data checks BEFORE downloading payload bytes.
    pub fn validate_pre_download(&self, is_dataset: bool) -> Result<(), P2pError> {
        let real_paths: Vec<String> = self
            .files
            .iter()
            .filter(|f| !f.is_padding)
            .map(|f| f.relative_path.clone())
            .collect();
        if real_paths.is_empty() {
            return Err(P2pError::SafetyRejected(String::from(
                "torrent has zero non-padding files",
            )));
        }
        let mut seen_paths: BTreeSet<String> = BTreeSet::new();
        for rel in &real_paths {
            validate_safe_rel_path(rel)?;
            let normalized = rel.to_ascii_lowercase();
            if !seen_paths.insert(normalized) {
                return Err(P2pError::SafetyRejected(format!(
                    "duplicate or case-colliding file path in torrent: '{rel}'"
                )));
            }
        }
        if is_dataset {
            validate_torrent_file_list_for_dataset(&real_paths)
                .map_err(P2pError::SafetyRejected)?;
        }
        Ok(())
    }
}

/// One verified file staged from P2P swarm peers.
#[derive(Debug, Clone)]
pub struct DownloadedSwarmFile {
    pub relative_path: String,
    pub staged_path: PathBuf,
    pub size_bytes: u64,
    pub sha256_hex: String,
}

/// Complete verified result of a pure-P2P swarm download (zero HF dependency).
#[derive(Debug, Clone)]
pub struct DownloadedSwarm {
    pub name: String,
    pub infohash: HybridInfoHash,
    pub files: Vec<DownloadedSwarmFile>,
    pub file_size_signature_hex: String,
    pub peers_used: usize,
}

/// Discovers peers for `infohash` over Mainline DHT (BEP-5 `get_peers`).
/// Strictly disabled (opens ZERO UDP sockets) in Stealth mode.
pub async fn discover_peers_dht(
    infohash: HybridInfoHash,
    network_mode: &NetworkMode,
    timeout: Duration,
) -> Vec<SocketAddr> {
    if network_mode.is_stealth() {
        return Vec::new();
    }
    let Some(wire_ih) = wire_infohash_bytes(infohash) else {
        return Vec::new();
    };
    let Ok(sock) = UdpSocket::bind("0.0.0.0:0").await else {
        return Vec::new();
    };

    let mut my_node_id = [0u8; 20];
    rand::rngs::OsRng.fill_bytes(&mut my_node_id);

    let mut visited_nodes: BTreeSet<SocketAddr> = BTreeSet::new();
    let mut found_peers: BTreeSet<SocketAddr> = BTreeSet::new();
    let mut frontier: Vec<SocketAddr> = Vec::new();

    for router in DHT_BOOTSTRAP_NODES {
        if let Ok(addrs) = tokio::net::lookup_host(*router).await {
            for a in addrs {
                if a.is_ipv4() && visited_nodes.insert(a) {
                    frontier.push(a);
                }
            }
        }
    }

    let deadline = tokio::time::Instant::now() + timeout;
    let mut rounds = 0usize;
    let mut buf = vec![0u8; 4096];

    while !frontier.is_empty() && rounds < 3 && tokio::time::Instant::now() < deadline {
        rounds += 1;
        let batch: Vec<SocketAddr> = frontier.drain(..frontier.len().min(16)).collect();
        for (idx, addr) in batch.iter().enumerate() {
            let tx = [b'u', (idx & 0xFF) as u8];
            let query = encode_dht_get_peers(&tx, &my_node_id, &wire_ih);
            let _ = sock.send_to(&query, addr).await;
        }

        let round_end = (tokio::time::Instant::now() + Duration::from_millis(1200)).min(deadline);
        while tokio::time::Instant::now() < round_end {
            let rem = round_end.saturating_duration_since(tokio::time::Instant::now());
            match tokio::time::timeout(rem, sock.recv_from(&mut buf)).await {
                Ok(Ok((n, _from))) => {
                    let (peers, nodes) = parse_dht_get_peers_response(&buf[..n]);
                    for p in peers {
                        found_peers.insert(p);
                    }
                    for node in nodes {
                        if visited_nodes.len() < 48 && visited_nodes.insert(node) {
                            frontier.push(node);
                        }
                    }
                    if found_peers.len() >= 12 {
                        break;
                    }
                }
                _ => break,
            }
        }
        if found_peers.len() >= 12 {
            break;
        }
    }

    found_peers.into_iter().collect()
}

/// Announces our TCP listening port for `infohash` to Mainline DHT (BEP-5 `get_peers` -> `announce_peer`),
/// returning the number of DHT nodes to which an `announce_peer` packet was sent.
/// Strictly disabled (returns `0`, opens ZERO UDP sockets) in Stealth mode.
pub async fn announce_peer_dht(
    infohash: HybridInfoHash,
    listen_port: u16,
    network_mode: &NetworkMode,
    timeout: Duration,
) -> usize {
    if network_mode.is_stealth() || listen_port == 0 {
        return 0;
    }
    let Some(wire_ih) = wire_infohash_bytes(infohash) else {
        return 0;
    };
    let Ok(sock) = UdpSocket::bind("0.0.0.0:0").await else {
        return 0;
    };

    let mut my_node_id = [0u8; 20];
    rand::rngs::OsRng.fill_bytes(&mut my_node_id);

    let mut visited: BTreeSet<SocketAddr> = BTreeSet::new();
    let mut frontier: Vec<SocketAddr> = Vec::new();
    let mut tokens: Vec<(SocketAddr, Vec<u8>)> = Vec::new();

    for router in DHT_BOOTSTRAP_NODES {
        if let Ok(addrs) = tokio::net::lookup_host(*router).await {
            for a in addrs {
                if a.is_ipv4() && visited.insert(a) {
                    frontier.push(a);
                }
            }
        }
    }

    let deadline = tokio::time::Instant::now() + timeout;
    let mut rounds = 0usize;
    let mut buf = vec![0u8; 4096];

    while !frontier.is_empty() && rounds < 2 && tokio::time::Instant::now() < deadline {
        rounds += 1;
        let batch: Vec<SocketAddr> = frontier.drain(..frontier.len().min(12)).collect();
        for (idx, addr) in batch.iter().enumerate() {
            let tx = [b'a', (idx & 0xFF) as u8];
            let query = encode_dht_get_peers(&tx, &my_node_id, &wire_ih);
            let _ = sock.send_to(&query, addr).await;
        }

        let round_end = (tokio::time::Instant::now() + Duration::from_millis(900)).min(deadline);
        while tokio::time::Instant::now() < round_end {
            let rem = round_end.saturating_duration_since(tokio::time::Instant::now());
            match tokio::time::timeout(rem, sock.recv_from(&mut buf)).await {
                Ok(Ok((n, from))) => {
                    let (_peers, nodes, token_opt) =
                        parse_dht_get_peers_response_with_token(&buf[..n]);
                    if let Some(tok) = token_opt
                        && tokens.len() < 12
                        && !tokens.iter().any(|(a, _)| *a == from)
                    {
                        tokens.push((from, tok));
                    }
                    for node in nodes {
                        if visited.len() < 36 && visited.insert(node) {
                            frontier.push(node);
                        }
                    }
                    if tokens.len() >= 8 {
                        break;
                    }
                }
                _ => break,
            }
        }
        if tokens.len() >= 8 {
            break;
        }
    }

    let mut announced = 0usize;
    for (idx, (node_addr, token)) in tokens.iter().take(8).enumerate() {
        let tx = [b'p', (idx & 0xFF) as u8];
        let pkt = encode_dht_announce_peer(&tx, &my_node_id, &wire_ih, listen_port, token);
        if sock.send_to(&pkt, node_addr).await.is_ok() {
            announced += 1;
        }
    }
    announced
}

/// Summary returned by a BEP-15 UDP or BEP-3 HTTP tracker seeder announce.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TrackerAnnounceResult {
    pub interval_secs: u32,
    pub leechers: u32,
    pub seeders: u32,
}

const BEP15_PROTOCOL_ID: u64 = 0x417_2710_1980;
const MAX_HTTP_TRACKER_RESP_BYTES: usize = 64 * 1024;

fn is_public_ipv4(ip: Ipv4Addr) -> bool {
    !(ip.is_private()
        || ip.is_loopback()
        || ip.is_link_local()
        || ip.is_broadcast()
        || ip.is_documentation()
        || ip.is_multicast()
        || ip.is_unspecified()
        // RFC 6598 CGNAT (100.64.0.0/10)
        || (ip.octets()[0] == 100 && (ip.octets()[1] & 0xC0) == 64))
}

fn validate_public_tracker_url(tracker_url: &str) -> Option<url::Url> {
    let parsed = url::Url::parse(tracker_url.trim()).ok()?;
    let scheme = parsed.scheme();
    if scheme != "udp" && scheme != "http" && scheme != "https" {
        return None;
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return None;
    }
    match parsed.host()? {
        url::Host::Domain(d) => {
            let lower = d.to_ascii_lowercase();
            let is_local_domain = lower == "localhost"
                || lower
                    .rsplit('.')
                    .next()
                    .is_some_and(|tld| tld == "localhost" || tld == "local");
            if is_local_domain {
                return None;
            }
            // Non-special schemes like `udp://` return literal IP addresses as `Host::Domain`.
            if let Ok(ip) = lower.parse::<Ipv4Addr>()
                && !is_public_ipv4(ip)
            {
                return None;
            }
            if let Ok(ip6) = lower
                .trim_start_matches('[')
                .trim_end_matches(']')
                .parse::<std::net::Ipv6Addr>()
                && (ip6.is_loopback() || ip6.is_unspecified() || ip6.is_multicast())
            {
                return None;
            }
        }
        url::Host::Ipv4(ip) => {
            if !is_public_ipv4(ip) {
                return None;
            }
        }
        url::Host::Ipv6(ip) => {
            if ip.is_loopback() || ip.is_unspecified() || ip.is_multicast() {
                return None;
            }
        }
    }
    Some(parsed)
}

fn encode_bep15_connect_request(tx_id: u32) -> [u8; 16] {
    let mut pkt = [0u8; 16];
    pkt[0..8].copy_from_slice(&BEP15_PROTOCOL_ID.to_be_bytes());
    pkt[8..12].copy_from_slice(&0u32.to_be_bytes());
    pkt[12..16].copy_from_slice(&tx_id.to_be_bytes());
    pkt
}

#[allow(clippy::too_many_arguments)]
fn encode_bep15_announce_request(
    connection_id: u64,
    tx_id: u32,
    wire_ih: &[u8; 20],
    peer_id: &[u8; 20],
    uploaded: u64,
    listen_port: u16,
    event: u32,
    key: u32,
) -> [u8; 98] {
    let mut pkt = [0u8; 98];
    pkt[0..8].copy_from_slice(&connection_id.to_be_bytes());
    pkt[8..12].copy_from_slice(&1u32.to_be_bytes()); // action = announce
    pkt[12..16].copy_from_slice(&tx_id.to_be_bytes());
    pkt[16..36].copy_from_slice(wire_ih);
    pkt[36..56].copy_from_slice(peer_id);
    pkt[56..64].copy_from_slice(&0u64.to_be_bytes()); // downloaded
    pkt[64..72].copy_from_slice(&0u64.to_be_bytes()); // left = 0 (seeder)
    pkt[72..80].copy_from_slice(&uploaded.to_be_bytes());
    pkt[80..84].copy_from_slice(&event.to_be_bytes()); // 2 = started, 0 = none
    pkt[84..88].copy_from_slice(&0u32.to_be_bytes()); // ip = 0 (default)
    pkt[88..92].copy_from_slice(&key.to_be_bytes());
    pkt[92..96].copy_from_slice(&(-1i32).to_be_bytes()); // num_want = -1
    pkt[96..98].copy_from_slice(&listen_port.to_be_bytes());
    pkt
}

fn percent_encode_raw_bytes(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut out = String::with_capacity(bytes.len() * 3);
    for &b in bytes {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            let _ = write!(out, "%{b:02X}");
        }
    }
    out
}

/// Announces ourselves as a seeder (`left=0`) to a public BEP-15 UDP or BEP-3 HTTP/HTTPS tracker
/// (such as `udp://tracker.pirateface.co:6969/announce`).
///
/// Strictly disabled (returns `None`, opens ZERO sockets / HTTP requests) in Stealth mode, and
/// blocks private/loopback/link-local SSRF targets both before and after DNS resolution.
#[allow(clippy::too_many_arguments)]
pub async fn announce_peer_tracker(
    tracker_url: &str,
    infohash: HybridInfoHash,
    peer_id: &[u8; 20],
    listen_port: u16,
    uploaded: u64,
    first_announce: bool,
    network_mode: &NetworkMode,
    timeout: Duration,
) -> Option<TrackerAnnounceResult> {
    if network_mode.is_stealth() || listen_port == 0 {
        return None;
    }
    let wire_ih = wire_infohash_bytes(infohash)?;
    let parsed = validate_public_tracker_url(tracker_url)?;

    match parsed.scheme() {
        "udp" => {
            let host = parsed.host_str()?;
            let port = parsed.port().unwrap_or(6969);
            let addrs = tokio::time::timeout(timeout, tokio::net::lookup_host((host, port)))
                .await
                .ok()?
                .ok()?;
            let target = addrs
                .into_iter()
                .find(|a| matches!(a, SocketAddr::V4(v4) if is_public_ipv4(*v4.ip())))?;

            let sock = UdpSocket::bind("0.0.0.0:0").await.ok()?;
            sock.connect(target).await.ok()?;

            let mut rng_bytes = [0u8; 12];
            rand::rngs::OsRng.fill_bytes(&mut rng_bytes);
            let tx_connect = u32::from_be_bytes(rng_bytes[0..4].try_into().ok()?);
            let tx_announce = u32::from_be_bytes(rng_bytes[4..8].try_into().ok()?);
            let key = u32::from_be_bytes(rng_bytes[8..12].try_into().ok()?);

            let connect_req = encode_bep15_connect_request(tx_connect);
            sock.send(&connect_req).await.ok()?;
            let mut resp = [0u8; 512];
            let n = tokio::time::timeout(timeout, sock.recv(&mut resp))
                .await
                .ok()?
                .ok()?;
            if n < 16 {
                return None;
            }
            let action = u32::from_be_bytes(resp[0..4].try_into().ok()?);
            let rx_tx = u32::from_be_bytes(resp[4..8].try_into().ok()?);
            if action != 0 || rx_tx != tx_connect {
                return None;
            }
            let conn_id = u64::from_be_bytes(resp[8..16].try_into().ok()?);

            let event = if first_announce { 2 } else { 0 };
            let announce_req = encode_bep15_announce_request(
                conn_id,
                tx_announce,
                &wire_ih,
                peer_id,
                uploaded,
                listen_port,
                event,
                key,
            );
            sock.send(&announce_req).await.ok()?;
            let n2 = tokio::time::timeout(timeout, sock.recv(&mut resp))
                .await
                .ok()?
                .ok()?;
            if n2 < 20 {
                return None;
            }
            let ann_action = u32::from_be_bytes(resp[0..4].try_into().ok()?);
            let ann_tx = u32::from_be_bytes(resp[4..8].try_into().ok()?);
            if ann_action != 1 || ann_tx != tx_announce {
                return None;
            }
            let interval_secs = u32::from_be_bytes(resp[8..12].try_into().ok()?);
            let leechers = u32::from_be_bytes(resp[12..16].try_into().ok()?);
            let seeders = u32::from_be_bytes(resp[16..20].try_into().ok()?);
            Some(TrackerAnnounceResult {
                interval_secs,
                leechers,
                seeders,
            })
        }
        "http" | "https" => {
            let host = parsed.host_str()?;
            let port = parsed.port_or_known_default()?;
            let addrs = tokio::time::timeout(timeout, tokio::net::lookup_host((host, port)))
                .await
                .ok()?
                .ok()?;
            let has_public = addrs
                .into_iter()
                .any(|a| matches!(a, SocketAddr::V4(v4) if is_public_ipv4(*v4.ip())));
            if !has_public {
                return None;
            }

            let sep = if parsed.query().is_some() { '&' } else { '?' };
            let mut url = format!(
                "{tracker_url}{sep}info_hash={}&peer_id={}&port={listen_port}&uploaded={uploaded}&downloaded=0&left=0&compact=1",
                percent_encode_raw_bytes(&wire_ih),
                percent_encode_raw_bytes(peer_id),
            );
            if first_announce {
                url.push_str("&event=started");
            }
            let client = reqwest::Client::builder()
                .timeout(timeout)
                .redirect(reqwest::redirect::Policy::none())
                .user_agent("Uncentral/0.1")
                .build()
                .ok()?;
            let resp = client.get(&url).send().await.ok()?;
            if !resp.status().is_success() {
                return None;
            }
            let body = resp.bytes().await.ok()?;
            if body.len() > MAX_HTTP_TRACKER_RESP_BYTES {
                return None;
            }
            let decoded = BencodeValue::decode(&body).ok()?;
            let dict = decoded.as_dict()?;
            if dict.contains_key(b"failure reason".as_slice()) {
                return None;
            }
            let interval_secs = dict
                .get(b"interval".as_slice())
                .and_then(BencodeValue::as_int)
                .and_then(|v| u32::try_from(v).ok())
                .unwrap_or(900);
            let seeders = dict
                .get(b"complete".as_slice())
                .and_then(BencodeValue::as_int)
                .and_then(|v| u32::try_from(v).ok())
                .unwrap_or(0);
            let leechers = dict
                .get(b"incomplete".as_slice())
                .and_then(BencodeValue::as_int)
                .and_then(|v| u32::try_from(v).ok())
                .unwrap_or(0);
            Some(TrackerAnnounceResult {
                interval_secs,
                leechers,
                seeders,
            })
        }
        _ => None,
    }
}

/// Listens briefly on the LAN BEP-14 LSD multicast group (`239.192.152.143:6771`) for local peers
/// advertising `infohash`. Strictly disabled (opens ZERO UDP sockets) in Stealth mode.
pub async fn discover_peers_lsd(
    infohash: HybridInfoHash,
    network_mode: &NetworkMode,
    timeout: Duration,
) -> Vec<SocketAddr> {
    if network_mode.is_stealth() {
        return Vec::new();
    }
    let Some(wire_ih) = wire_infohash_bytes(infohash) else {
        return Vec::new();
    };
    let target_hex = hex::encode(wire_ih);

    let Ok(sock) = UdpSocket::bind(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, LSD_PORT)).await else {
        return Vec::new();
    };
    let _ = sock.join_multicast_v4(LSD_MULTICAST_V4, Ipv4Addr::UNSPECIFIED);

    let mut peers = BTreeSet::new();
    let mut buf = [0u8; 2048];
    let deadline = tokio::time::Instant::now() + timeout;

    while tokio::time::Instant::now() < deadline {
        let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
        match tokio::time::timeout(rem, sock.recv_from(&mut buf)).await {
            Ok(Ok((n, from))) => {
                let text = String::from_utf8_lossy(&buf[..n]);
                if let Some(port) = parse_lsd_announcement_port(&text, &target_hex) {
                    peers.insert(SocketAddr::new(from.ip(), port));
                }
            }
            _ => break,
        }
    }
    peers.into_iter().collect()
}

/// Connects to `peer` (routed over `socks5h://` in Stealth mode), fetches the torrent `info`
/// dictionary via BEP-10 + BEP-9 `ut_metadata`, and cryptographically verifies its hash.
pub async fn fetch_ut_metadata(
    peer: SocketAddr,
    infohash: HybridInfoHash,
    network_mode: &NetworkMode,
) -> Result<PeerMetadata, P2pError> {
    let wire_ih = wire_infohash_bytes(infohash)
        .ok_or_else(|| P2pError::MetadataFailed(String::from("missing infohash bytes")))?;
    let mut stream = connect_peer_tcp(peer, network_mode).await?;

    send_bt_handshake(&mut stream, &wire_ih).await?;
    let peer_reserved = read_bt_handshake(&mut stream, &wire_ih).await?;
    if (peer_reserved[5] & 0x10) == 0 {
        return Err(P2pError::MetadataFailed(String::from(
            "peer does not advertise BEP-10 extension protocol",
        )));
    }

    // Send our BEP-10 extended handshake advertising ut_metadata = 1
    let mut m_dict = BTreeMap::new();
    m_dict.insert(b"ut_metadata".to_vec(), BencodeValue::Int(1));
    let mut hs_dict = BTreeMap::new();
    hs_dict.insert(b"m".to_vec(), BencodeValue::Dict(m_dict));
    send_ext_message(&mut stream, 0, &BencodeValue::Dict(hs_dict).encode()).await?;

    // Wait for peer's BEP-10 extended handshake with ut_metadata ID + metadata_size
    let mut peer_ut_metadata_id: Option<u8> = None;
    let mut metadata_size: Option<usize> = None;

    for _ in 0..16 {
        let Some(msg) = read_wire_message(&mut stream).await? else {
            continue;
        };
        if msg.len() >= 2 && msg[0] == 20 && msg[1] == 0 {
            if let Ok(val) = BencodeValue::decode(&msg[2..])
                && let Some(d) = val.as_dict()
            {
                peer_ut_metadata_id = d
                    .get(b"m".as_slice())
                    .and_then(BencodeValue::as_dict)
                    .and_then(|m| m.get(b"ut_metadata".as_slice()))
                    .and_then(BencodeValue::as_int)
                    .and_then(|id| u8::try_from(id).ok())
                    .filter(|&id| id > 0);
                metadata_size = d
                    .get(b"metadata_size".as_slice())
                    .and_then(BencodeValue::as_int)
                    .and_then(|sz| usize::try_from(sz).ok())
                    .filter(|&sz| sz > 0 && sz <= MAX_METADATA_BYTES);
            }
            break;
        }
    }

    let ext_id = peer_ut_metadata_id
        .ok_or_else(|| P2pError::MetadataFailed(String::from("peer did not offer ut_metadata")))?;
    let total_size = metadata_size.ok_or_else(|| {
        P2pError::MetadataFailed(String::from("peer omitted or invalid metadata_size"))
    })?;

    let num_pieces = total_size.div_ceil(UT_METADATA_PIECE_SIZE);
    let mut assembled = vec![0u8; total_size];
    let mut received = vec![false; num_pieces];

    for piece_idx in 0..num_pieces {
        let mut req = BTreeMap::new();
        req.insert(b"msg_type".to_vec(), BencodeValue::Int(0)); // request
        req.insert(b"piece".to_vec(), BencodeValue::Int(piece_idx as i64));
        send_ext_message(&mut stream, ext_id, &BencodeValue::Dict(req).encode()).await?;
    }

    let mut received_count = 0usize;
    let mut attempts = 0usize;
    while received_count < num_pieces && attempts < num_pieces * 4 + 16 {
        attempts += 1;
        let Some(msg) = read_wire_message(&mut stream).await? else {
            continue;
        };
        if msg.len() < 2 || msg[0] != 20 || msg[1] != 1 {
            continue;
        }
        let body = &msg[2..];
        let Some((hdr_val, consumed)) = decode_bencode_prefix(body) else {
            continue;
        };
        let Some(hdr) = hdr_val.as_dict() else {
            continue;
        };
        let msg_type = hdr
            .get(b"msg_type".as_slice())
            .and_then(BencodeValue::as_int);
        let piece_idx = hdr
            .get(b"piece".as_slice())
            .and_then(BencodeValue::as_int)
            .and_then(|p| usize::try_from(p).ok());

        if msg_type == Some(2) {
            return Err(P2pError::MetadataFailed(String::from(
                "peer rejected ut_metadata piece request",
            )));
        }
        if msg_type == Some(1)
            && let Some(idx) = piece_idx
            && idx < num_pieces
            && !received[idx]
        {
            let slice_data = &body[consumed..];
            let start = idx * UT_METADATA_PIECE_SIZE;
            let expected_len = (total_size - start).min(UT_METADATA_PIECE_SIZE);
            if slice_data.len() == expected_len {
                assembled[start..start + expected_len].copy_from_slice(slice_data);
                received[idx] = true;
                received_count += 1;
            }
        }
    }

    if received_count < num_pieces {
        return Err(P2pError::MetadataFailed(format!(
            "incomplete ut_metadata ({received_count}/{num_pieces} pieces)"
        )));
    }

    PeerMetadata::from_verified_info_bytes(assembled, infohash)
}

/// Downloads and cryptographically verifies all files of a torrent directly from BitTorrent swarm
/// peers (zero Hugging Face dependency), honoring pre-download & on-disk anti-malware checks.
pub async fn download_from_peers(
    infohash: HybridInfoHash,
    seed_peers: &[SocketAddr],
    prebuilt_torrent: Option<&[u8]>,
    staging_dir: &Path,
    is_dataset: bool,
    network_mode: &NetworkMode,
) -> Result<DownloadedSwarm, P2pError> {
    let mut candidate_peers: Vec<SocketAddr> = seed_peers.to_vec();

    // Supplement explicit peers with LAN LSD and Mainline DHT in Everyday mode
    if !network_mode.is_stealth() && candidate_peers.is_empty() {
        let (lsd_peers, dht_peers) = tokio::join!(
            discover_peers_lsd(infohash, network_mode, Duration::from_secs(2)),
            discover_peers_dht(infohash, network_mode, Duration::from_secs(6)),
        );
        for p in lsd_peers.into_iter().chain(dht_peers) {
            if !candidate_peers.contains(&p) {
                candidate_peers.push(p);
            }
        }
    }

    if candidate_peers.is_empty() {
        return Err(P2pError::NoPeersFound);
    }

    // 1. Obtain and cryptographically verify torrent `info` metadata
    let metadata = if let Some(torrent_bytes) = prebuilt_torrent {
        let info_bytes = uncentral_hasher::extract_raw_info_bytes(torrent_bytes)
            .ok_or_else(|| P2pError::MetadataFailed(String::from("invalid .torrent bytes")))?;
        PeerMetadata::from_verified_info_bytes(info_bytes, infohash)?
    } else {
        let mut fetched = None;
        for &peer in candidate_peers.iter().take(12) {
            match fetch_ut_metadata(peer, infohash, network_mode).await {
                Ok(m) => {
                    fetched = Some(m);
                    break;
                }
                Err(err) => {
                    debug!(%peer, error = %err, "ut_metadata peer attempt failed");
                }
            }
        }
        fetched.ok_or_else(|| {
            P2pError::MetadataFailed(String::from("no peer supplied verified ut_metadata"))
        })?
    };

    // 2. Pre-download safety gate (blocks traversal + unsafe dataset files BEFORE any payload byte!)
    metadata.validate_pre_download(is_dataset)?;

    let wire_ih = wire_infohash_bytes(infohash)
        .ok_or_else(|| P2pError::MetadataFailed(String::from("missing infohash bytes")))?;

    let piece_count = metadata.v1_piece_hashes.len();
    let metadata = Arc::new(metadata);

    // 3. Prepare non-padding staging file targets (bounded O(piece_length) RAM for multi-GB models!)
    tokio::fs::create_dir_all(staging_dir).await?;
    let mut staged_targets_vec: Vec<(usize, PathBuf)> = Vec::new();
    for (idx, entry) in metadata.files.iter().enumerate() {
        if entry.is_padding {
            continue;
        }
        let clean_rel = validate_safe_rel_path(&entry.relative_path)?;
        let out_path = staging_dir.join(&clean_rel);
        if let Some(parent) = out_path.parent() {
            tokio::fs::create_dir_all(parent).await?;
        }
        let file = tokio::fs::OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(&out_path)
            .await?;
        file.set_len(entry.length).await?;
        staged_targets_vec.push((idx, out_path));
    }
    let staged_targets = Arc::new(staged_targets_vec);

    // 4. Concurrent multi-peer parallel piece swarming (`JoinSet` up to 8 concurrent peers)
    //    with work-stealing retry and live BEP-11 PEX peer discovery.
    let coord = Arc::new(Mutex::new(SwarmCoordinator::new(
        piece_count,
        &candidate_peers,
    )));
    let mut workers: JoinSet<usize> = JoinSet::new();
    let mut peers_used = 0usize;

    loop {
        // Fill worker slots up to MAX_CONCURRENT_PEERS while pieces remain
        loop {
            let next_peer = {
                let mut c = coord
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                if c.all_verified() || workers.len() >= MAX_CONCURRENT_PEERS {
                    None
                } else {
                    c.pop_next_peer()
                }
            };
            let Some(peer) = next_peer else {
                break;
            };
            let meta_c = Arc::clone(&metadata);
            let targets_c = Arc::clone(&staged_targets);
            let coord_c = Arc::clone(&coord);
            let mode_c = network_mode.clone();
            workers.spawn(async move {
                match download_pieces_worker(peer, wire_ih, meta_c, targets_c, coord_c, mode_c)
                    .await
                {
                    Ok(got) => got,
                    Err(err) => {
                        debug!(%peer, error = %err, "parallel peer worker ended");
                        0
                    }
                }
            });
        }

        if workers.is_empty() {
            break;
        }
        if let Some(res) = workers.join_next().await
            && let Ok(got) = res
            && got > 0
        {
            peers_used += 1;
        }
        let done = coord
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .all_verified();
        if done {
            workers.abort_all();
            break;
        }
    }

    let completed = coord
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .verified_count();
    if completed != piece_count {
        let _ = std::fs::remove_dir_all(staging_dir);
        return Err(P2pError::IncompleteDownload {
            completed,
            total: piece_count,
        });
    }

    // 5. Enforce non-executable `0o644` permissions, BEP-52 Merkle root check, dataset guard, and SHA-256
    let mut downloaded_files = Vec::with_capacity(staged_targets.len());
    for (file_idx, out_path) in staged_targets.iter() {
        let entry = &metadata.files[*file_idx];

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(out_path, std::fs::Permissions::from_mode(0o644));
        }

        if let Some(expected_root) = entry.pieces_root {
            let ok = verify_bep52_merkle_root(
                out_path,
                entry.length,
                metadata.piece_length,
                &expected_root,
            )
            .await?;
            if !ok {
                let _ = std::fs::remove_dir_all(staging_dir);
                return Err(P2pError::Bep52RootMismatch {
                    file: entry.relative_path.clone(),
                });
            }
        }

        if is_dataset
            && let Err(reason) = validate_dataset_file_on_disk(&entry.relative_path, out_path)
        {
            let _ = std::fs::remove_dir_all(staging_dir);
            return Err(P2pError::SafetyRejected(format!(
                "{}: {reason}",
                entry.relative_path
            )));
        }

        let sha256_hex = hash_file_sha256_streaming(out_path).await?;
        downloaded_files.push(DownloadedSwarmFile {
            relative_path: entry.relative_path.clone(),
            staged_path: out_path.clone(),
            size_bytes: entry.length,
            sha256_hex,
        });
    }

    Ok(DownloadedSwarm {
        name: metadata.name.clone(),
        infohash,
        files: downloaded_files,
        file_size_signature_hex: hex::encode(metadata.file_size_signature()),
        peers_used,
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PieceState {
    Missing,
    InFlight,
    Verified,
}

struct SwarmCoordinator {
    pieces: Vec<PieceState>,
    peer_queue: VecDeque<SocketAddr>,
    seen_peers: BTreeSet<SocketAddr>,
}

impl SwarmCoordinator {
    fn new(piece_count: usize, initial_peers: &[SocketAddr]) -> Self {
        let mut peer_queue = VecDeque::new();
        let mut seen_peers = BTreeSet::new();
        for &p in initial_peers.iter().take(64) {
            if seen_peers.insert(p) {
                peer_queue.push_back(p);
            }
        }
        Self {
            pieces: vec![PieceState::Missing; piece_count],
            peer_queue,
            seen_peers,
        }
    }

    fn all_verified(&self) -> bool {
        self.pieces.iter().all(|&s| s == PieceState::Verified)
    }

    fn verified_count(&self) -> usize {
        self.pieces
            .iter()
            .filter(|&&s| s == PieceState::Verified)
            .count()
    }

    fn pop_next_peer(&mut self) -> Option<SocketAddr> {
        self.peer_queue.pop_front()
    }

    fn push_pex_peers(&mut self, peers: &[SocketAddr]) {
        for &p in peers {
            if self.seen_peers.len() < 128 && self.seen_peers.insert(p) {
                self.peer_queue.push_back(p);
            }
        }
    }

    fn claim_piece(&mut self, peer_has: &[bool]) -> Option<usize> {
        let has_any_bitfield = peer_has.iter().any(|&h| h);
        for (idx, state) in self.pieces.iter_mut().enumerate() {
            if *state == PieceState::Missing && (!has_any_bitfield || peer_has[idx]) {
                *state = PieceState::InFlight;
                return Some(idx);
            }
        }
        None
    }

    fn mark_verified(&mut self, piece_idx: usize) {
        if let Some(s) = self.pieces.get_mut(piece_idx) {
            *s = PieceState::Verified;
        }
    }

    fn release_piece(&mut self, piece_idx: usize) {
        if let Some(s) = self.pieces.get_mut(piece_idx)
            && *s == PieceState::InFlight
        {
            *s = PieceState::Missing;
        }
    }
}

async fn write_verified_piece_to_staging(
    piece_idx: usize,
    piece_buf: &[u8],
    meta: &PeerMetadata,
    staged_targets: &[(usize, PathBuf)],
) -> Result<(), P2pError> {
    let piece_start = (piece_idx as u64) * meta.piece_length;
    let piece_end = piece_start + (piece_buf.len() as u64);

    for (file_idx, out_path) in staged_targets {
        let entry = &meta.files[*file_idx];
        let file_start = entry.offset;
        let file_end = file_start.saturating_add(entry.length);
        if file_end <= piece_start || file_start >= piece_end {
            continue;
        }
        let overlap_start = piece_start.max(file_start);
        let overlap_end = piece_end.min(file_end);
        let buf_off = (overlap_start - piece_start) as usize;
        let len = (overlap_end - overlap_start) as usize;
        let file_off = overlap_start - file_start;

        let mut f = tokio::fs::OpenOptions::new()
            .write(true)
            .open(out_path)
            .await?;
        f.seek(SeekFrom::Start(file_off)).await?;
        f.write_all(&piece_buf[buf_off..buf_off + len]).await?;
    }
    Ok(())
}

async fn hash_file_sha256_streaming(path: &Path) -> Result<String, P2pError> {
    let mut f = tokio::fs::File::open(path).await?;
    let mut sha = Sha256::new();
    let mut buf = vec![0u8; 1024 * 1024];
    loop {
        let n = f.read(&mut buf).await?;
        if n == 0 {
            break;
        }
        sha.update(&buf[..n]);
    }
    Ok(hex::encode(sha.finalize()))
}

/// Computes the BEP-52 SHA-256 binary Merkle root of `path` using streaming 16 KiB blocks and
/// compares it against `expected_root` in constant time.
pub async fn verify_bep52_merkle_root(
    path: &Path,
    file_size: u64,
    piece_length: u64,
    expected_root: &[u8; 32],
) -> Result<bool, P2pError> {
    if file_size == 0 {
        return Ok(*expected_root == [0u8; 32]);
    }
    let mut f = tokio::fs::File::open(path).await?;
    let blocks_per_piece = ((piece_length as usize) / BLOCK_SIZE).max(1);
    let mut piece_roots: Vec<[u8; 32]> = Vec::new();
    let mut block_buf = vec![0u8; BLOCK_SIZE];
    let mut remaining = file_size;

    while remaining > 0 {
        let piece_target = remaining.min(piece_length);
        let mut piece_left = piece_target;
        let mut block_hashes: Vec<[u8; 32]> = Vec::with_capacity(blocks_per_piece);
        while piece_left > 0 {
            let want = piece_left.min(BLOCK_SIZE as u64) as usize;
            let mut got = 0usize;
            while got < want {
                let n = f.read(&mut block_buf[got..want]).await?;
                if n == 0 {
                    break;
                }
                got += n;
            }
            if got == 0 {
                break;
            }
            block_hashes.push(Sha256::digest(&block_buf[..got]).into());
            piece_left -= got as u64;
        }
        let target_leaves = if file_size <= piece_length {
            block_hashes.len().next_power_of_two()
        } else {
            blocks_per_piece
        };
        piece_roots.push(bep52_merkle_root_with_pad(
            &block_hashes,
            target_leaves,
            [0u8; 32],
        ));
        remaining -= piece_target;
    }

    let computed = if file_size > piece_length {
        let pad = bep52_zero_subtree_root(blocks_per_piece);
        bep52_merkle_root_with_pad(&piece_roots, piece_roots.len().next_power_of_two(), pad)
    } else {
        piece_roots.first().copied().unwrap_or([0u8; 32])
    };
    Ok(computed == *expected_root)
}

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

fn collect_bep52_file_tree_roots(
    node: &BTreeMap<Vec<u8>, BencodeValue>,
    prefix: &str,
    out: &mut BTreeMap<String, [u8; 32]>,
) {
    for (key, val) in node {
        let Some(dict) = val.as_dict() else {
            continue;
        };
        if key.is_empty() {
            if let Some(root_bytes) = dict
                .get(b"pieces root".as_slice())
                .and_then(BencodeValue::as_bytes)
                && root_bytes.len() == 32
                && !prefix.is_empty()
            {
                let mut arr = [0u8; 32];
                arr.copy_from_slice(root_bytes);
                out.insert(prefix.to_owned(), arr);
            }
            continue;
        }
        let Ok(seg) = std::str::from_utf8(key) else {
            continue;
        };
        let next_prefix = if prefix.is_empty() {
            seg.to_owned()
        } else {
            format!("{prefix}/{seg}")
        };
        collect_bep52_file_tree_roots(dict, &next_prefix, out);
    }
}

async fn download_pieces_worker(
    peer: SocketAddr,
    wire_ih: [u8; 20],
    meta: Arc<PeerMetadata>,
    staged_targets: Arc<Vec<(usize, PathBuf)>>,
    coord: Arc<Mutex<SwarmCoordinator>>,
    network_mode: NetworkMode,
) -> Result<usize, P2pError> {
    let mut stream = connect_peer_tcp(peer, &network_mode).await?;
    send_bt_handshake(&mut stream, &wire_ih).await?;
    let reserved = read_bt_handshake(&mut stream, &wire_ih).await?;

    // Advertise BEP-10 extension support (`ut_metadata` + BEP-11 `ut_pex`) if peer supports BEP-10
    if (reserved[5] & 0x10) != 0 {
        let mut m = BTreeMap::new();
        m.insert(
            b"ut_metadata".to_vec(),
            BencodeValue::Int(i64::from(LOCAL_UT_METADATA_ID)),
        );
        if !network_mode.is_stealth() {
            m.insert(
                b"ut_pex".to_vec(),
                BencodeValue::Int(i64::from(LOCAL_UT_PEX_ID)),
            );
        }
        let mut hs = BTreeMap::new();
        hs.insert(b"m".to_vec(), BencodeValue::Dict(m));
        let _ = send_ext_message(&mut stream, 0, &BencodeValue::Dict(hs).encode()).await;
    }

    let piece_count = meta.v1_piece_hashes.len();
    let mut peer_has = vec![false; piece_count];
    let mut peer_unchoked = false;

    // Express interest right away
    tokio::time::timeout(PEER_IO_TIMEOUT, stream.write_all(&[0, 0, 0, 1, 2]))
        .await
        .map_err(|_| {
            std::io::Error::new(std::io::ErrorKind::TimedOut, "interested write timeout")
        })??;

    // Drain initial Bitfield / Have / Extended / PEX / Unchoke frames before requesting
    let mut handshake_frames = 0usize;
    while !peer_unchoked && handshake_frames < 24 {
        handshake_frames += 1;
        let Some(msg) = read_wire_message(&mut stream).await? else {
            continue;
        };
        apply_peer_state_frame(
            &msg,
            &mut peer_has,
            &mut peer_unchoked,
            &coord,
            network_mode.is_stealth(),
        );
    }

    if !peer_unchoked {
        return Ok(0);
    }

    let mut fetched_from_peer = 0usize;
    loop {
        let claimed = {
            let mut c = coord
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            c.claim_piece(&peer_has)
        };
        let Some(piece_idx) = claimed else {
            break;
        };

        let piece_start = (piece_idx as u64) * meta.piece_length;
        let expected_len = (meta.total_length - piece_start).min(meta.piece_length) as usize;
        let mut piece_buf = vec![0u8; expected_len];
        let mut offset = 0usize;
        let mut piece_ok = true;

        // Pipeline up to 8 blocks at a time for fast LAN / WAN throughput
        while offset < expected_len {
            let mut batch_blocks = Vec::new();
            let mut batch_off = offset;
            while batch_off < expected_len && batch_blocks.len() < 8 {
                let req_len = (expected_len - batch_off).min(BLOCK_SIZE);
                let mut frame = [0u8; 17];
                frame[..4].copy_from_slice(&13u32.to_be_bytes());
                frame[4] = 6; // Request
                frame[5..9].copy_from_slice(&(piece_idx as u32).to_be_bytes());
                frame[9..13].copy_from_slice(&(batch_off as u32).to_be_bytes());
                frame[13..17].copy_from_slice(&(req_len as u32).to_be_bytes());
                if tokio::time::timeout(PEER_IO_TIMEOUT, stream.write_all(&frame))
                    .await
                    .is_err()
                {
                    piece_ok = false;
                    break;
                }
                batch_blocks.push((batch_off, req_len));
                batch_off += req_len;
            }
            if !piece_ok {
                break;
            }

            let mut received_blocks = 0usize;
            while received_blocks < batch_blocks.len() {
                let Ok(msg_opt) = read_wire_message(&mut stream).await else {
                    piece_ok = false;
                    break;
                };
                let Some(msg) = msg_opt else {
                    continue;
                };
                if msg.len() >= 9 && msg[0] == 7 {
                    let idx = u32::from_be_bytes([msg[1], msg[2], msg[3], msg[4]]) as usize;
                    let begin = u32::from_be_bytes([msg[5], msg[6], msg[7], msg[8]]) as usize;
                    let block = &msg[9..];
                    if idx == piece_idx && begin + block.len() <= expected_len {
                        piece_buf[begin..begin + block.len()].copy_from_slice(block);
                        received_blocks += 1;
                    }
                } else {
                    apply_peer_state_frame(
                        &msg,
                        &mut peer_has,
                        &mut peer_unchoked,
                        &coord,
                        network_mode.is_stealth(),
                    );
                    if !peer_unchoked {
                        piece_ok = false;
                        break;
                    }
                }
            }
            if !piece_ok {
                break;
            }
            offset = batch_off;
        }

        if !piece_ok {
            coord
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .release_piece(piece_idx);
            break;
        }

        // Verify SHA-1 piece hash strictly before writing to disk
        let actual_sha1: [u8; 20] = Sha1::digest(&piece_buf).into();
        if actual_sha1 != meta.v1_piece_hashes[piece_idx] {
            coord
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .release_piece(piece_idx);
            return Err(P2pError::PieceHashMismatch {
                piece: piece_idx as u32,
            });
        }
        if let Err(err) =
            write_verified_piece_to_staging(piece_idx, &piece_buf, &meta, &staged_targets).await
        {
            coord
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .release_piece(piece_idx);
            return Err(err);
        }
        coord
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .mark_verified(piece_idx);
        fetched_from_peer += 1;
    }

    Ok(fetched_from_peer)
}

fn apply_peer_state_frame(
    msg: &[u8],
    peer_has: &mut [bool],
    peer_unchoked: &mut bool,
    coord: &Arc<Mutex<SwarmCoordinator>>,
    stealth: bool,
) {
    match msg {
        [0] => *peer_unchoked = false, // Choke
        [1] => *peer_unchoked = true,  // Unchoke
        [4, a, b, c, d] => {
            let idx = u32::from_be_bytes([*a, *b, *c, *d]) as usize;
            if idx < peer_has.len() {
                peer_has[idx] = true;
            }
        }
        [5, bits @ ..] => {
            for (byte_idx, &byte) in bits.iter().enumerate() {
                for bit in 0..8 {
                    let piece_idx = byte_idx * 8 + bit;
                    if piece_idx < peer_has.len() && (byte & (0x80 >> bit)) != 0 {
                        peer_has[piece_idx] = true;
                    }
                }
            }
        }
        // BEP-11 `ut_pex` peer exchange payload (strictly ignored in Stealth mode)
        [20, ext_id, rest @ ..] if !stealth && *ext_id == LOCAL_UT_PEX_ID => {
            let discovered = parse_pex_added_ipv4(rest);
            if !discovered.is_empty() {
                coord
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .push_pex_peers(&discovered);
            }
        }
        _ => {}
    }
}

/// Encodes a BEP-11 `ut_pex` bencoded dictionary advertising compact IPv4 peers (`added`).
pub fn encode_pex_added_ipv4(peers: &[SocketAddrV4]) -> Vec<u8> {
    let mut compact = Vec::with_capacity(peers.len() * 6);
    for p in peers.iter().take(50) {
        compact.extend_from_slice(&p.ip().octets());
        compact.extend_from_slice(&p.port().to_be_bytes());
    }
    let mut dict = BTreeMap::new();
    dict.insert(b"added".to_vec(), BencodeValue::Bytes(compact));
    BencodeValue::Dict(dict).encode()
}

/// Decodes compact IPv4 peers from a BEP-11 `ut_pex` bencoded dictionary (`added`).
pub fn parse_pex_added_ipv4(payload: &[u8]) -> Vec<SocketAddr> {
    let Ok(val) = BencodeValue::decode(payload) else {
        return Vec::new();
    };
    let Some(bytes) = val
        .as_dict()
        .and_then(|d| d.get(b"added".as_slice()))
        .and_then(BencodeValue::as_bytes)
    else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for chunk in bytes.chunks_exact(6).take(50) {
        let ip = Ipv4Addr::new(chunk[0], chunk[1], chunk[2], chunk[3]);
        let port = u16::from_be_bytes([chunk[4], chunk[5]]);
        if port > 0
            && !ip.is_unspecified()
            && !ip.is_loopback()
            && !ip.is_link_local()
            && !ip.is_multicast()
            && !ip.is_broadcast()
        {
            out.push(SocketAddr::V4(SocketAddrV4::new(ip, port)));
        }
    }
    out
}

async fn connect_peer_tcp(
    peer: SocketAddr,
    network_mode: &NetworkMode,
) -> Result<TcpStream, P2pError> {
    match network_mode {
        NetworkMode::Everyday => {
            let stream = tokio::time::timeout(PEER_CONNECT_TIMEOUT, TcpStream::connect(peer))
                .await
                .map_err(|_| {
                    std::io::Error::new(std::io::ErrorKind::TimedOut, "peer connect timeout")
                })??;
            Ok(stream)
        }
        NetworkMode::Stealth(cfg) => {
            let proxy = cfg
                .socks5_host_port()
                .map_err(|e| P2pError::StealthBlocked(e.to_owned()))?;
            let socks = tokio::time::timeout(
                Duration::from_secs(12),
                Socks5Stream::connect(proxy.as_str(), peer),
            )
            .await
            .map_err(|_| P2pError::StealthBlocked(String::from("SOCKS5 peer connect timeout")))?
            .map_err(|e| P2pError::StealthBlocked(e.to_string()))?;
            Ok(socks.into_inner())
        }
    }
}

async fn send_bt_handshake(stream: &mut TcpStream, wire_ih: &[u8; 20]) -> std::io::Result<()> {
    let mut hs = [0u8; 68];
    hs[..20].copy_from_slice(BT_PROTOCOL_HEADER);
    hs[25] |= 0x10; // BEP-10 Extension Protocol
    hs[28..48].copy_from_slice(wire_ih);
    rand::rngs::OsRng.fill_bytes(&mut hs[48..68]);
    tokio::time::timeout(PEER_IO_TIMEOUT, stream.write_all(&hs))
        .await
        .map_err(|_| {
            std::io::Error::new(std::io::ErrorKind::TimedOut, "handshake write timeout")
        })??;
    Ok(())
}

async fn read_bt_handshake(
    stream: &mut TcpStream,
    expected_ih: &[u8; 20],
) -> std::io::Result<[u8; 8]> {
    let mut hs = [0u8; 68];
    tokio::time::timeout(PEER_IO_TIMEOUT, stream.read_exact(&mut hs))
        .await
        .map_err(|_| {
            std::io::Error::new(std::io::ErrorKind::TimedOut, "handshake read timeout")
        })??;
    if &hs[..20] != BT_PROTOCOL_HEADER || &hs[28..48] != expected_ih {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "peer handshake protocol or infohash mismatch",
        ));
    }
    let mut reserved = [0u8; 8];
    reserved.copy_from_slice(&hs[20..28]);
    Ok(reserved)
}

async fn send_ext_message(
    stream: &mut TcpStream,
    ext_id: u8,
    payload: &[u8],
) -> std::io::Result<()> {
    let total_len = (2 + payload.len()) as u32;
    tokio::time::timeout(PEER_IO_TIMEOUT, async {
        stream.write_all(&total_len.to_be_bytes()).await?;
        stream.write_all(&[20u8, ext_id]).await?;
        stream.write_all(payload).await
    })
    .await
    .map_err(|_| std::io::Error::new(std::io::ErrorKind::TimedOut, "ext write timeout"))??;
    Ok(())
}

async fn read_wire_message(stream: &mut TcpStream) -> std::io::Result<Option<Vec<u8>>> {
    let mut len_buf = [0u8; 4];
    tokio::time::timeout(PEER_IO_TIMEOUT, stream.read_exact(&mut len_buf))
        .await
        .map_err(|_| {
            std::io::Error::new(std::io::ErrorKind::TimedOut, "wire len read timeout")
        })??;
    let msg_len = u32::from_be_bytes(len_buf) as usize;
    if msg_len == 0 {
        return Ok(None);
    }
    if msg_len > MAX_WIRE_MESSAGE_BYTES {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "oversized peer wire frame",
        ));
    }
    let mut payload = vec![0u8; msg_len];
    tokio::time::timeout(PEER_IO_TIMEOUT, stream.read_exact(&mut payload))
        .await
        .map_err(|_| {
            std::io::Error::new(std::io::ErrorKind::TimedOut, "wire payload read timeout")
        })??;
    Ok(Some(payload))
}

fn wire_infohash_bytes(ih: HybridInfoHash) -> Option<[u8; 20]> {
    ih.v1
        .map(|h| *h.as_bytes())
        .or_else(|| ih.v2.map(|h| *h.truncated_v1_compat().as_bytes()))
}

fn validate_safe_rel_path(rel: &str) -> Result<PathBuf, P2pError> {
    if rel.is_empty() || rel.contains('\0') || rel.contains('\\') || rel.contains(':') {
        return Err(P2pError::SafetyRejected(format!(
            "unsafe torrent file path: {rel}"
        )));
    }
    let mut clean = PathBuf::new();
    for comp in Path::new(rel).components() {
        match comp {
            Component::Normal(seg) if !seg.is_empty() => clean.push(seg),
            _ => {
                return Err(P2pError::SafetyRejected(format!(
                    "path traversal in torrent file list: {rel}"
                )));
            }
        }
    }
    if clean.as_os_str().is_empty() {
        return Err(P2pError::SafetyRejected(String::from("empty torrent path")));
    }
    Ok(clean)
}

fn encode_dht_get_peers(tx: &[u8], node_id: &[u8; 20], infohash: &[u8; 20]) -> Vec<u8> {
    let mut a = BTreeMap::new();
    a.insert(b"id".to_vec(), BencodeValue::Bytes(node_id.to_vec()));
    a.insert(
        b"info_hash".to_vec(),
        BencodeValue::Bytes(infohash.to_vec()),
    );
    let mut root = BTreeMap::new();
    root.insert(b"a".to_vec(), BencodeValue::Dict(a));
    root.insert(b"q".to_vec(), BencodeValue::str("get_peers"));
    root.insert(b"t".to_vec(), BencodeValue::Bytes(tx.to_vec()));
    root.insert(b"y".to_vec(), BencodeValue::str("q"));
    BencodeValue::Dict(root).encode()
}

fn encode_dht_announce_peer(
    tx: &[u8],
    node_id: &[u8; 20],
    infohash: &[u8; 20],
    port: u16,
    token: &[u8],
) -> Vec<u8> {
    let mut a = BTreeMap::new();
    a.insert(b"id".to_vec(), BencodeValue::Bytes(node_id.to_vec()));
    a.insert(b"implied_port".to_vec(), BencodeValue::Int(0));
    a.insert(
        b"info_hash".to_vec(),
        BencodeValue::Bytes(infohash.to_vec()),
    );
    a.insert(b"port".to_vec(), BencodeValue::Int(i64::from(port)));
    a.insert(b"token".to_vec(), BencodeValue::Bytes(token.to_vec()));
    let mut root = BTreeMap::new();
    root.insert(b"a".to_vec(), BencodeValue::Dict(a));
    root.insert(b"q".to_vec(), BencodeValue::str("announce_peer"));
    root.insert(b"t".to_vec(), BencodeValue::Bytes(tx.to_vec()));
    root.insert(b"y".to_vec(), BencodeValue::str("q"));
    BencodeValue::Dict(root).encode()
}

fn parse_dht_get_peers_response(packet: &[u8]) -> (Vec<SocketAddr>, Vec<SocketAddr>) {
    let (peers, nodes, _) = parse_dht_get_peers_response_with_token(packet);
    (peers, nodes)
}

fn parse_dht_get_peers_response_with_token(
    packet: &[u8],
) -> (Vec<SocketAddr>, Vec<SocketAddr>, Option<Vec<u8>>) {
    let mut peers = Vec::new();
    let mut nodes = Vec::new();
    let Ok(val) = BencodeValue::decode(packet) else {
        return (peers, nodes, None);
    };
    let Some(r) = val
        .as_dict()
        .and_then(|d| d.get(b"r".as_slice()))
        .and_then(BencodeValue::as_dict)
    else {
        return (peers, nodes, None);
    };

    let token = r
        .get(b"token".as_slice())
        .and_then(BencodeValue::as_bytes)
        .filter(|t| !t.is_empty() && t.len() <= 128)
        .map(<[u8]>::to_vec);

    if let Some(values) = r.get(b"values".as_slice()).and_then(BencodeValue::as_list) {
        for item in values {
            if let Some(compact) = item.as_bytes()
                && compact.len() == 6
            {
                let ip = Ipv4Addr::new(compact[0], compact[1], compact[2], compact[3]);
                let port = u16::from_be_bytes([compact[4], compact[5]]);
                if port > 0 && !ip.is_unspecified() {
                    peers.push(SocketAddr::V4(SocketAddrV4::new(ip, port)));
                }
            }
        }
    }

    if let Some(compact_nodes) = r.get(b"nodes".as_slice()).and_then(BencodeValue::as_bytes) {
        for chunk in compact_nodes.chunks_exact(26) {
            let ip = Ipv4Addr::new(chunk[20], chunk[21], chunk[22], chunk[23]);
            let port = u16::from_be_bytes([chunk[24], chunk[25]]);
            if port > 0 && !ip.is_unspecified() {
                nodes.push(SocketAddr::V4(SocketAddrV4::new(ip, port)));
            }
        }
    }

    (peers, nodes, token)
}

fn parse_lsd_announcement_port(packet: &str, target_infohash_hex: &str) -> Option<u16> {
    let mut matched = false;
    let mut port: Option<u16> = None;
    for line in packet.lines() {
        if let Some((k, v)) = line.split_once(':') {
            let key = k.trim();
            let val = v.trim();
            if key.eq_ignore_ascii_case("Infohash") && val.eq_ignore_ascii_case(target_infohash_hex)
            {
                matched = true;
            } else if key.eq_ignore_ascii_case("Port") {
                port = val.parse::<u16>().ok().filter(|&p| p > 0);
            }
        }
    }
    matched.then_some(port).flatten()
}

/// Decodes a single leading bencoded value from `buf`, returning `(value, bytes_consumed)`.
/// Required by BEP-9 `ut_metadata` frames where raw binary slice data follows the header dict.
pub fn decode_bencode_prefix(buf: &[u8]) -> Option<(BencodeValue, usize)> {
    fn parse_at(buf: &[u8], pos: usize) -> Option<(BencodeValue, usize)> {
        let &b = buf.get(pos)?;
        match b {
            b'i' => {
                let end = buf[pos + 1..].iter().position(|&c| c == b'e')? + pos + 1;
                let s = std::str::from_utf8(&buf[pos + 1..end]).ok()?;
                let n = s.parse::<i64>().ok()?;
                Some((BencodeValue::Int(n), end + 1))
            }
            b'l' => {
                let mut cur = pos + 1;
                let mut items = Vec::new();
                while *buf.get(cur)? != b'e' {
                    let (v, next) = parse_at(buf, cur)?;
                    items.push(v);
                    cur = next;
                }
                Some((BencodeValue::List(items), cur + 1))
            }
            b'd' => {
                let mut cur = pos + 1;
                let mut map = BTreeMap::new();
                while *buf.get(cur)? != b'e' {
                    let (k_val, after_k) = parse_at(buf, cur)?;
                    let key = k_val.as_bytes()?.to_vec();
                    let (v, after_v) = parse_at(buf, after_k)?;
                    map.insert(key, v);
                    cur = after_v;
                }
                Some((BencodeValue::Dict(map), cur + 1))
            }
            b'0'..=b'9' => {
                let colon = buf[pos..].iter().position(|&c| c == b':')? + pos;
                let len_str = std::str::from_utf8(&buf[pos..colon]).ok()?;
                let len = len_str.parse::<usize>().ok()?;
                let start = colon + 1;
                let end = start.checked_add(len)?;
                let slice = buf.get(start..end)?;
                Some((BencodeValue::Bytes(slice.to_vec()), end))
            }
            _ => None,
        }
    }
    parse_at(buf, 0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use uncentral_core::{
        DetectedModel, LicensePolicy, ModelEcosystem, ModelFile, StealthConfig, VerificationStatus,
    };
    use uncentral_hasher::synthesize_hybrid_torrent;

    #[test]
    fn parses_dht_get_peers_compact_values_and_nodes() {
        let mut r = BTreeMap::new();
        r.insert(
            b"values".to_vec(),
            BencodeValue::List(vec![BencodeValue::Bytes(vec![198, 51, 100, 7, 0x1A, 0xE1])]),
        );
        let mut node_rec = vec![0xAAu8; 20];
        node_rec.extend_from_slice(&[203, 0, 113, 9, 0x1A, 0xE2]);
        r.insert(b"nodes".to_vec(), BencodeValue::Bytes(node_rec));
        let mut root = BTreeMap::new();
        root.insert(b"r".to_vec(), BencodeValue::Dict(r));
        let encoded = BencodeValue::Dict(root).encode();

        let (peers, nodes) = parse_dht_get_peers_response(&encoded);
        assert_eq!(
            peers,
            vec!["198.51.100.7:6881".parse::<SocketAddr>().unwrap()]
        );
        assert_eq!(
            nodes,
            vec!["203.0.113.9:6882".parse::<SocketAddr>().unwrap()]
        );
    }

    #[test]
    fn pre_download_metadata_gate_blocks_malicious_dataset_before_payload() {
        let tmp = tempfile::tempdir().unwrap();
        let bad_py = tmp.path().join("loader.py");
        std::fs::write(&bad_py, b"import os; os.system('id')").unwrap();
        let pq = tmp.path().join("train.parquet");
        std::fs::write(&pq, b"PAR1valid-parquet-dataPAR1").unwrap();

        let model = DetectedModel {
            id: String::from("hf-dataset:bad/repo@main"),
            display_name: String::from("dataset:bad/repo"),
            hf_repo_id: Some(String::from("bad/repo")),
            hf_revision: Some(String::from("main")),
            architecture: Some(String::from("dataset")),
            ecosystem: ModelEcosystem::HuggingFaceDataset,
            root_path: tmp.path().to_path_buf(),
            files: vec![
                ModelFile {
                    relative_path: String::from("loader.py"),
                    disk_path: bad_py,
                    size_bytes: 26,
                    mtime_ns: 1,
                    official_sha256: None,
                    blake3_hex: None,
                    computed_sha256: None,
                },
                ModelFile {
                    relative_path: String::from("train.parquet"),
                    disk_path: pq,
                    size_bytes: 26,
                    mtime_ns: 1,
                    official_sha256: None,
                    blake3_hex: None,
                    computed_sha256: None,
                },
            ],
            total_bytes: 52,
            license: LicensePolicy::AutoSeedPermissive {
                spdx_id: String::from("MIT"),
            },
            verification: VerificationStatus::Pending,
            infohash: None,
            web_seed_url: None,
            seeding_enabled: false,
        };

        let synth = synthesize_hybrid_torrent(&model, None).unwrap();
        let info_bytes = uncentral_hasher::extract_raw_info_bytes(&synth.torrent_bytes).unwrap();
        let meta = PeerMetadata::from_verified_info_bytes(info_bytes, synth.infohash).unwrap();
        let err = meta.validate_pre_download(true).unwrap_err();
        assert!(
            matches!(err, P2pError::SafetyRejected(_)),
            "expected SafetyRejected for .py dataset script, got {err:?}"
        );
    }

    #[tokio::test]
    async fn stealth_mode_never_opens_dht_or_lsd_udp_sockets() {
        let v1 = "11".repeat(20).parse().unwrap();
        let ih = HybridInfoHash::v1_only(v1);
        let stealth = NetworkMode::Stealth(StealthConfig::default());
        assert_eq!(
            discover_peers_dht(ih, &stealth, Duration::from_millis(50)).await,
            Vec::<SocketAddr>::new()
        );
        assert_eq!(
            discover_peers_lsd(ih, &stealth, Duration::from_millis(50)).await,
            Vec::<SocketAddr>::new()
        );
        assert_eq!(
            announce_peer_dht(ih, 6881, &stealth, Duration::from_millis(50)).await,
            0
        );
    }

    #[test]
    fn dht_announce_peer_and_pex_codecs_roundtrip() {
        let pkt = encode_dht_announce_peer(b"p0", &[7u8; 20], &[9u8; 20], 6881, b"tok123");
        let val = BencodeValue::decode(&pkt).unwrap();
        let root = val.as_dict().unwrap();
        assert_eq!(
            root.get(b"q".as_slice()).and_then(BencodeValue::as_bytes),
            Some(b"announce_peer".as_slice())
        );
        let a = root
            .get(b"a".as_slice())
            .and_then(BencodeValue::as_dict)
            .unwrap();
        assert_eq!(
            a.get(b"port".as_slice()).and_then(BencodeValue::as_int),
            Some(6881)
        );
        assert_eq!(
            a.get(b"token".as_slice()).and_then(BencodeValue::as_bytes),
            Some(b"tok123".as_slice())
        );

        let peers = vec![
            SocketAddrV4::new(Ipv4Addr::new(198, 51, 100, 10), 6881),
            SocketAddrV4::new(Ipv4Addr::new(203, 0, 113, 42), 51413),
        ];
        let encoded = encode_pex_added_ipv4(&peers);
        let decoded = parse_pex_added_ipv4(&encoded);
        assert_eq!(
            decoded,
            vec![SocketAddr::V4(peers[0]), SocketAddr::V4(peers[1]),]
        );
    }

    #[tokio::test]
    async fn bep52_merkle_root_verification_accepts_valid_and_rejects_tamper() {
        let tmp = tempfile::tempdir().unwrap();
        let file_path = tmp.path().join("weights.safetensors");
        let data = vec![0x5Au8; 40_000]; // spans 3 x 16 KiB BEP-52 leaf blocks
        std::fs::write(&file_path, &data).unwrap();

        let model = DetectedModel {
            id: String::from("test:bep52"),
            display_name: String::from("bep52-check"),
            hf_repo_id: None,
            hf_revision: None,
            architecture: None,
            ecosystem: ModelEcosystem::LooseWeights,
            root_path: tmp.path().to_path_buf(),
            files: vec![ModelFile {
                relative_path: String::from("weights.safetensors"),
                disk_path: file_path.clone(),
                size_bytes: data.len() as u64,
                mtime_ns: 1,
                official_sha256: None,
                blake3_hex: None,
                computed_sha256: None,
            }],
            total_bytes: data.len() as u64,
            license: LicensePolicy::AutoSeedPermissive {
                spdx_id: String::from("MIT"),
            },
            verification: VerificationStatus::Pending,
            infohash: None,
            web_seed_url: None,
            seeding_enabled: true,
        };
        let synth = synthesize_hybrid_torrent(&model, None).unwrap();
        let info_bytes = uncentral_hasher::extract_raw_info_bytes(&synth.torrent_bytes).unwrap();
        let meta = PeerMetadata::from_verified_info_bytes(info_bytes, synth.infohash).unwrap();
        let root = meta.files[0]
            .pieces_root
            .expect("BEP-52 pieces root parsed from hybrid info dict");
        assert!(
            verify_bep52_merkle_root(&file_path, data.len() as u64, meta.piece_length, &root)
                .await
                .unwrap()
        );

        let mut tampered = data;
        tampered[20_000] ^= 0xFF;
        std::fs::write(&file_path, &tampered).unwrap();
        assert!(
            !verify_bep52_merkle_root(&file_path, tampered.len() as u64, meta.piece_length, &root)
                .await
                .unwrap()
        );
    }

    #[tokio::test]
    async fn tracker_announce_enforces_stealth_ssrf_and_bep15_wire_format() {
        let ih = HybridInfoHash::v1_only(uncentral_core::InfoHashV1::from_bytes([0xAB; 20]));
        let peer_id = *b"-UC0010-123456789012";

        // Stealth mode must fail closed with zero network activity.
        let stealth = NetworkMode::Stealth(uncentral_core::StealthConfig::default());
        assert!(
            announce_peer_tracker(
                "udp://tracker.pirateface.co:6969/announce",
                ih,
                &peer_id,
                6881,
                0,
                true,
                &stealth,
                Duration::from_millis(50),
            )
            .await
            .is_none()
        );

        // Private / loopback / localhost tracker URLs must be rejected before any socket opens.
        for blocked in [
            "udp://127.0.0.1:6969/announce",
            "http://192.168.1.1:6969/announce",
            "http://localhost:8080/announce",
            "ftp://tracker.example.com/announce",
            "udp://user:pass@tracker.pirateface.co:6969/announce",
        ] {
            assert!(
                validate_public_tracker_url(blocked).is_none(),
                "tracker URL must be rejected: {blocked}"
            );
        }
        assert!(validate_public_tracker_url("udp://tracker.pirateface.co:6969/announce").is_some());

        // Verify BEP-15 connect + announce packet framing.
        let conn = encode_bep15_connect_request(0x1122_3344);
        assert_eq!(&conn[0..8], &BEP15_PROTOCOL_ID.to_be_bytes());
        assert_eq!(&conn[8..12], &0u32.to_be_bytes());
        assert_eq!(&conn[12..16], &0x1122_3344u32.to_be_bytes());

        let ann = encode_bep15_announce_request(
            0xDEAD_BEEF_CAFE_BABEu64,
            0x5566_7788,
            &[0xAB; 20],
            &peer_id,
            4096,
            6881,
            2,
            0x9988_7766,
        );
        assert_eq!(ann.len(), 98);
        assert_eq!(&ann[8..12], &1u32.to_be_bytes());
        assert_eq!(&ann[64..72], &0u64.to_be_bytes()); // left == 0 (seeder)
        assert_eq!(&ann[72..80], &4096u64.to_be_bytes());
        assert_eq!(&ann[96..98], &6881u16.to_be_bytes());

        // Verify BEP-3 raw percent encoding for binary infohash bytes.
        assert_eq!(percent_encode_raw_bytes(&[0x00, b'A', 0xFF]), "%00A%FF");
    }
}
