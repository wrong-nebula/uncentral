//! Pure-Rust BitTorrent Swarm Engine implementing:
//! - BEP-3 Peer Wire TCP seeding (direct zero-copy reads from local model files)
//! - BEP-16 Super-Seeding mode (single rare-piece announcements when seeders < 3)
//! - BEP-14 Local Service Discovery (LSD) UDP multicast (strictly disabled in Stealth mode)
//! - BEP-5 Mainline DHT UDP bootstrap (strictly disabled in Stealth mode)
//! - BEP-19 Hugging Face HTTP Web-Seed streaming downloader (SOCKS5-aware in Stealth mode)
//! - Adaptive upload bandwidth rate limiting

use std::collections::{BTreeMap, HashMap};
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use futures_util::StreamExt;
use rand::RngCore;
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::{Notify, watch};
use tracing::{debug, info, warn};
use uncentral_core::{HybridInfoHash, NetworkMode};
use uncentral_crypto::ct_eq_32;
use uncentral_hasher::bencode::BencodeValue;
use uncentral_ipc::TorrentSwarmMetric;
use uncentral_torrent_api::{
    DownloadSpec, EngineBudget, EngineMetrics, SeedSpec, TorrentEngine, TorrentEngineError,
};

const BT_PROTOCOL_HEADER: &[u8] = b"\x13BitTorrent protocol";
const LSD_MULTICAST_ADDR: SocketAddrV4 = SocketAddrV4::new(Ipv4Addr::new(239, 192, 152, 143), 6771);
const MAX_BLOCK_REQUEST_BYTES: usize = 64 * 1024;
const PEER_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const PEER_IDLE_READ_TIMEOUT: Duration = Duration::from_secs(120);
const PEER_WRITE_TIMEOUT: Duration = Duration::from_secs(30);
const UT_METADATA_PIECE_SIZE: usize = 16 * 1024;
const LOCAL_UT_METADATA_ID: u8 = 1;
const LOCAL_UT_PEX_ID: u8 = 2;

#[derive(Debug, Clone)]
enum SliceSource {
    File(PathBuf),
    ZeroPad,
}

#[derive(Debug, Clone)]
struct MappedSlice {
    source: SliceSource,
    length: u64,
}

#[derive(Debug)]
struct ActiveSeed {
    model_id: String,
    infohash: HybridInfoHash,
    piece_length: u64,
    total_length: u64,
    slices: Vec<MappedSlice>,
    info_bytes: Vec<u8>,
    trackers: Vec<String>,
    super_seeding: bool,
    revoked: AtomicBool,
    uploaded_bytes: AtomicU64,
    connected_peers: AtomicU64,
    estimated_seeders: AtomicU64,
    next_super_piece: AtomicU64,
    recent_peers: Mutex<Vec<SocketAddrV4>>,
}

impl ActiveSeed {
    fn piece_count(&self) -> u64 {
        if self.piece_length == 0 {
            return 0;
        }
        self.total_length.div_ceil(self.piece_length)
    }

    /// Reads `[piece_idx * piece_length + begin .. + len]` directly from the read-only local files.
    fn read_block(&self, piece_idx: u32, begin: u32, len: usize) -> Option<Vec<u8>> {
        if len == 0 || len > MAX_BLOCK_REQUEST_BYTES || self.piece_length == 0 {
            return None;
        }
        // BEP-3: a block request MUST NOT cross a piece boundary (`begin + len <= piece_length`).
        if u64::from(begin).checked_add(len as u64)? > self.piece_length {
            return None;
        }
        let abs_offset = u64::from(piece_idx)
            .checked_mul(self.piece_length)?
            .checked_add(u64::from(begin))?;
        if abs_offset.checked_add(len as u64)? > self.total_length {
            return None;
        }

        let mut out = vec![0u8; len];
        let mut filled = 0usize;
        let mut cursor = 0u64;

        for slice in &self.slices {
            let slice_end = cursor + slice.length;
            let req_pos = abs_offset + filled as u64;
            if req_pos < slice_end {
                let offset_in_file = req_pos - cursor;
                let avail = (slice_end - req_pos) as usize;
                let to_read = avail.min(len - filled);

                match &slice.source {
                    SliceSource::File(disk_path) => {
                        let mut f = File::open(disk_path).ok()?;
                        f.seek(SeekFrom::Start(offset_in_file)).ok()?;
                        f.read_exact(&mut out[filled..filled + to_read]).ok()?;
                    }
                    SliceSource::ZeroPad => {
                        // `out` is already zero-initialized for synthetic BEP-47 padding regions
                    }
                }
                filled += to_read;
                if filled == len {
                    break;
                }
            }
            cursor = slice_end;
        }

        if filled == len { Some(out) } else { None }
    }
}

#[derive(Debug)]
struct SharedState {
    /// Keyed by 20-byte wire infohash (v1 and/or truncated v2).
    seeds_by_wire_hash: Mutex<HashMap<[u8; 20], Arc<ActiveSeed>>>,
    /// Keyed by model_id.
    seeds_by_model_id: Mutex<HashMap<String, Arc<ActiveSeed>>>,
    network_mode: Mutex<NetworkMode>,
    budget: Mutex<EngineBudget>,
    total_uploaded_bytes: AtomicU64,
    active_connections: AtomicU64,
    stealth_active: AtomicBool,
    udp_disabled: AtomicBool,
    peer_id: Mutex<[u8; 20]>,
    seed_notify: Arc<Notify>,
}

/// Pure-Rust production BitTorrent engine suitable for zero-C++-dependency builds.
#[derive(Debug)]
pub struct NativeSwarmEngine {
    state: Arc<SharedState>,
    listen_port: u16,
    udp_control_tx: watch::Sender<bool>,
    bg_tasks: Vec<tokio::task::JoinHandle<()>>,
}

impl Drop for NativeSwarmEngine {
    fn drop(&mut self) {
        let _ = self.udp_control_tx.send(false);
        for h in &self.bg_tasks {
            h.abort();
        }
    }
}

impl NativeSwarmEngine {
    /// Starts the TCP BitTorrent peer wire listener and background LAN LSD announcer.
    /// When `initial_stealth` is true, boots fail-closed: binds TCP on `127.0.0.1` only (zero
    /// LAN exposure) and NEVER opens a UDP/LSD socket unless switched back to Everyday mode.
    pub async fn start(bind_port: u16, initial_stealth: bool) -> Result<Self, TorrentEngineError> {
        let bind_ip = if initial_stealth {
            "127.0.0.1"
        } else {
            "0.0.0.0"
        };
        let listener = TcpListener::bind((bind_ip, bind_port)).await?;
        let listen_port = listener.local_addr()?.port();

        let peer_id = generate_peer_id(initial_stealth);
        let initial_mode = if initial_stealth {
            NetworkMode::Stealth(uncentral_core::StealthConfig::default())
        } else {
            NetworkMode::Everyday
        };
        let state = Arc::new(SharedState {
            seeds_by_wire_hash: Mutex::new(HashMap::new()),
            seeds_by_model_id: Mutex::new(HashMap::new()),
            network_mode: Mutex::new(initial_mode),
            budget: Mutex::new(EngineBudget {
                paused: false,
                max_upload_bps: 2_000_000,
                max_connections: 60,
                super_seed_rare: true,
            }),
            total_uploaded_bytes: AtomicU64::new(0),
            active_connections: AtomicU64::new(0),
            stealth_active: AtomicBool::new(initial_stealth),
            udp_disabled: AtomicBool::new(initial_stealth),
            peer_id: Mutex::new(peer_id),
            seed_notify: Arc::new(Notify::new()),
        });

        let (udp_control_tx, udp_control_rx) = watch::channel(!initial_stealth);

        // Spawn TCP BitTorrent Peer Wire server (enforces Stealth drop + max_connections)
        let tcp_state = Arc::clone(&state);
        let tcp_task = tokio::spawn(async move {
            loop {
                match listener.accept().await {
                    Ok((stream, addr)) => {
                        if tcp_state.stealth_active.load(Ordering::Acquire) {
                            debug!(peer = %addr, "dropping direct inbound peer connection in Stealth mode");
                            drop(stream);
                            continue;
                        }
                        let budget = *tcp_state
                            .budget
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner);
                        let max_conn = u64::from(budget.max_connections.max(1));
                        if budget.paused
                            || tcp_state.active_connections.load(Ordering::Relaxed) >= max_conn
                        {
                            drop(stream);
                            continue;
                        }
                        let prev = tcp_state.active_connections.fetch_add(1, Ordering::AcqRel);
                        if prev >= max_conn {
                            tcp_state.active_connections.fetch_sub(1, Ordering::AcqRel);
                            drop(stream);
                            continue;
                        }
                        let st = Arc::clone(&tcp_state);
                        tokio::spawn(async move {
                            let _conn_guard = TotalConnGuard(Arc::clone(&st));
                            if let Err(err) = handle_peer_connection(stream, addr, st).await {
                                debug!(peer = %addr, error = %err, "peer wire session ended");
                            }
                        });
                    }
                    Err(err) => {
                        warn!(error = %err, "peer wire accept error");
                        tokio::time::sleep(Duration::from_millis(100)).await;
                    }
                }
            }
        });

        // Spawn BEP-14 LSD LAN announcer (exits/drops UDP socket whenever Stealth disables UDP)
        let lsd_state = Arc::clone(&state);
        let lsd_udp_rx = udp_control_rx.clone();
        let lsd_task = tokio::spawn(async move {
            run_lsd_beacon_loop(lsd_state, listen_port, lsd_udp_rx).await;
        });

        // Spawn WAN NAT-PMP/UPnP port mapper + BEP-5 DHT `announce_peer` loop (0 sockets in Stealth)
        let wan_state = Arc::clone(&state);
        let wan_task = tokio::spawn(async move {
            run_wan_dht_and_nat_loop(wan_state, listen_port, udp_control_rx).await;
        });

        info!(
            port = listen_port,
            "native BitTorrent swarm engine listening"
        );
        Ok(Self {
            state,
            listen_port,
            udp_control_tx,
            bg_tasks: vec![tcp_task, lsd_task, wan_task],
        })
    }

    /// Returns the actual bound TCP listen port.
    pub const fn listen_port(&self) -> u16 {
        self.listen_port
    }

    /// Streams a model download using BEP-19 Hugging Face web seeds (routed via SOCKS5 in Stealth
    /// mode) directly into the authorized staging directory.
    pub async fn download_via_web_seed<F>(
        &self,
        spec: &DownloadSpec,
        mut on_progress: F,
    ) -> Result<Vec<PathBuf>, TorrentEngineError>
    where
        F: FnMut(u64, u64),
    {
        let base_url = spec.web_seed_url.as_deref().ok_or_else(|| {
            TorrentEngineError::DownloadFailed(String::from(
                "no BEP-19 web-seed URL available and 0 active peers",
            ))
        })?;
        validate_web_seed_base_url(base_url)?;

        let mode = self
            .state
            .network_mode
            .lock()
            .expect("network mode lock poisoned")
            .clone();

        let mut builder = reqwest::Client::builder()
            .timeout(Duration::from_secs(300))
            .referer(false)
            .user_agent(if mode.is_stealth() {
                "Mozilla/5.0"
            } else {
                "Uncentral/0.1"
            });

        if let Some(full_proxy) = mode
            .stealth_socks5h_proxy()
            .map_err(|e| TorrentEngineError::StealthBlocked(e.to_owned()))?
        {
            let proxy = reqwest::Proxy::all(&full_proxy)
                .map_err(|e| TorrentEngineError::StealthBlocked(e.to_string()))?;
            builder = builder.no_proxy().proxy(proxy);
        }

        let client = builder
            .build()
            .map_err(|e| TorrentEngineError::DownloadFailed(e.to_string()))?;

        tokio::fs::create_dir_all(&spec.staging_dir).await?;
        let total_expected: u64 = spec.file_specs.iter().map(|(_, sz, _)| *sz).sum();
        let mut downloaded_total: u64 = 0;
        let mut written_paths = Vec::with_capacity(spec.file_specs.len());

        for (rel_path, expected_sz, expected_sha) in &spec.file_specs {
            let clean_rel = validate_download_rel_path(rel_path)?;
            let url_rel = clean_rel.to_string_lossy().replace('\\', "/");
            let url = format!("{}/{}", base_url.trim_end_matches('/'), url_rel);
            let resp = client
                .get(&url)
                .send()
                .await
                .map_err(|e| TorrentEngineError::DownloadFailed(e.to_string()))?
                .error_for_status()
                .map_err(|e| TorrentEngineError::DownloadFailed(e.to_string()))?;

            let out_path = spec.staging_dir.join(&clean_rel);
            if let Some(parent) = out_path.parent() {
                tokio::fs::create_dir_all(parent).await?;
            }
            let mut file = tokio::fs::File::create(&out_path).await?;
            let mut hasher = Sha256::new();
            let mut file_bytes: u64 = 0;
            let mut stream = resp.bytes_stream();
            while let Some(chunk) = stream.next().await {
                let bytes = match chunk {
                    Ok(b) => b,
                    Err(e) => {
                        drop(file);
                        let _ = tokio::fs::remove_file(&out_path).await;
                        return Err(TorrentEngineError::DownloadFailed(e.to_string()));
                    }
                };
                file_bytes = file_bytes.saturating_add(bytes.len() as u64);
                if *expected_sz > 0 && file_bytes > *expected_sz {
                    drop(file);
                    let _ = tokio::fs::remove_file(&out_path).await;
                    return Err(TorrentEngineError::DownloadFailed(format!(
                        "downloaded file {url_rel} exceeded expected size ({file_bytes} > {expected_sz})"
                    )));
                }
                hasher.update(&bytes);
                file.write_all(&bytes).await?;
                downloaded_total = downloaded_total.saturating_add(bytes.len() as u64);
                on_progress(downloaded_total, total_expected.max(downloaded_total));
            }
            file.flush().await?;
            drop(file);

            if *expected_sz > 0 && file_bytes != *expected_sz {
                let _ = tokio::fs::remove_file(&out_path).await;
                return Err(TorrentEngineError::DownloadFailed(format!(
                    "downloaded file {url_rel} size mismatch ({file_bytes} != {expected_sz})"
                )));
            }

            if let Some(expected_hex) = expected_sha {
                let decoded = hex::decode(expected_hex.trim()).map_err(|_| {
                    TorrentEngineError::DownloadFailed(format!(
                        "invalid expected sha-256 hex for {url_rel}"
                    ))
                })?;
                let expected_arr: [u8; 32] = decoded.try_into().map_err(|_| {
                    TorrentEngineError::DownloadFailed(format!(
                        "invalid expected sha-256 length for {url_rel}"
                    ))
                })?;
                let actual_arr: [u8; 32] = hasher.finalize().into();
                if !ct_eq_32(&actual_arr, &expected_arr) {
                    let _ = tokio::fs::remove_file(&out_path).await;
                    return Err(TorrentEngineError::DownloadFailed(format!(
                        "sha-256 digest mismatch for {url_rel}"
                    )));
                }
            }
            written_paths.push(out_path);
        }

        Ok(written_paths)
    }
}

impl TorrentEngine for NativeSwarmEngine {
    fn engine_name(&self) -> &'static str {
        "native-rust-swarm"
    }

    fn set_network_mode(&self, mode: NetworkMode) -> Result<(), TorrentEngineError> {
        let is_stealth = matches!(mode, NetworkMode::Stealth(_));
        if let NetworkMode::Stealth(ref cfg) = mode {
            let has_vpn = cfg
                .vpn_interface
                .as_deref()
                .is_some_and(|v| !v.trim().is_empty());
            if cfg.socks5_proxy.is_some() {
                cfg.normalized_socks5h_proxy()
                    .map_err(|e| TorrentEngineError::StealthBlocked(e.to_owned()))?;
            } else if !has_vpn {
                return Err(TorrentEngineError::StealthBlocked(String::from(
                    "stealth mode requires a valid SOCKS5 proxy or VPN interface",
                )));
            }
        }
        *self
            .state
            .network_mode
            .lock()
            .expect("network_mode lock poisoned") = mode;
        *self.state.peer_id.lock().expect("peer_id lock poisoned") = generate_peer_id(is_stealth);
        self.state
            .stealth_active
            .store(is_stealth, Ordering::SeqCst);
        self.state.udp_disabled.store(is_stealth, Ordering::SeqCst);
        // Disable all UDP (LSD/DHT) immediately when Stealth is active
        let _ = self.udp_control_tx.send(!is_stealth);
        Ok(())
    }

    fn apply_budget(&self, budget: EngineBudget) -> Result<(), TorrentEngineError> {
        *self.state.budget.lock().expect("budget lock poisoned") = budget;
        Ok(())
    }

    fn add_seed(&self, spec: SeedSpec) -> Result<(), TorrentEngineError> {
        let piece_length = extract_piece_length(&spec.torrent_bytes).unwrap_or(4 * 1024 * 1024);
        let info_bytes =
            uncentral_hasher::extract_raw_info_bytes(&spec.torrent_bytes).unwrap_or_default();
        let trackers = uncentral_hasher::extract_tracker_urls(&spec.torrent_bytes);
        let (slices, total_length) = build_aligned_slices(&spec.torrent_bytes, &spec.file_paths)?;

        let seed = Arc::new(ActiveSeed {
            model_id: spec.model_id.clone(),
            infohash: spec.infohash,
            piece_length,
            total_length,
            slices,
            info_bytes,
            trackers,
            super_seeding: spec.super_seeding,
            revoked: AtomicBool::new(false),
            uploaded_bytes: AtomicU64::new(0),
            connected_peers: AtomicU64::new(0),
            estimated_seeders: AtomicU64::new(1),
            next_super_piece: AtomicU64::new(0),
            recent_peers: Mutex::new(Vec::new()),
        });

        // Lock ordering: `seeds_by_model_id` -> `seeds_by_wire_hash` (matches `remove_seed`).
        // If `model_id` is replaced with a different infohash, revoke & evict its old wire hashes.
        let mut by_model = self
            .state
            .seeds_by_model_id
            .lock()
            .expect("seeds_by_model_id lock poisoned");
        let prev = by_model.insert(spec.model_id, Arc::clone(&seed));

        let mut by_wire = self
            .state
            .seeds_by_wire_hash
            .lock()
            .expect("seeds_by_wire_hash lock poisoned");
        if let Some(old_seed) = prev {
            old_seed.revoked.store(true, Ordering::Release);
            if let Some(v1) = old_seed.infohash.v1 {
                by_wire.remove(v1.as_bytes());
            }
            if let Some(v2) = old_seed.infohash.v2 {
                by_wire.remove(v2.truncated_v1_compat().as_bytes());
            }
        }
        if let Some(v1) = spec.infohash.v1 {
            by_wire.insert(*v1.as_bytes(), Arc::clone(&seed));
        }
        if let Some(v2) = spec.infohash.v2 {
            by_wire.insert(*v2.truncated_v1_compat().as_bytes(), Arc::clone(&seed));
        }
        drop(by_wire);
        drop(by_model);
        self.state.seed_notify.notify_one();
        Ok(())
    }

    fn remove_seed(&self, model_id: &str) -> Result<(), TorrentEngineError> {
        let removed = self
            .state
            .seeds_by_model_id
            .lock()
            .expect("seeds_by_model_id lock poisoned")
            .remove(model_id);
        if let Some(seed) = removed {
            seed.revoked.store(true, Ordering::Release);
            let mut by_wire = self
                .state
                .seeds_by_wire_hash
                .lock()
                .expect("seeds_by_wire_hash lock poisoned");
            if let Some(v1) = seed.infohash.v1 {
                by_wire.remove(v1.as_bytes());
            }
            if let Some(v2) = seed.infohash.v2 {
                by_wire.remove(v2.truncated_v1_compat().as_bytes());
            }
        }
        Ok(())
    }

    fn metrics(&self) -> EngineMetrics {
        let seeds = self
            .state
            .seeds_by_model_id
            .lock()
            .expect("seeds_by_model_id lock poisoned");
        let active_torrents = seeds
            .values()
            .map(|s| TorrentSwarmMetric {
                model_id: s.model_id.clone(),
                infohash_canonical: s.infohash.canonical_id(),
                uploaded_bytes: s.uploaded_bytes.load(Ordering::Relaxed),
                upload_bps: 0,
                connected_peers: s.connected_peers.load(Ordering::Relaxed) as u32,
                estimated_seeders: s.estimated_seeders.load(Ordering::Relaxed) as u32,
                super_seeding: s.super_seeding,
            })
            .collect();
        EngineMetrics {
            total_uploaded_bytes: self.state.total_uploaded_bytes.load(Ordering::Relaxed),
            current_upload_bps: 0,
            active_torrents,
            stealth_active: self.state.stealth_active.load(Ordering::Relaxed),
            udp_disabled: self.state.udp_disabled.load(Ordering::Relaxed),
        }
    }
}

/// Handles a single inbound BitTorrent Peer Wire TCP connection (BEP-3 + BEP-16 super-seeding).
async fn handle_peer_connection(
    mut stream: TcpStream,
    addr: SocketAddr,
    state: Arc<SharedState>,
) -> std::io::Result<()> {
    // 1. Read 68-byte BitTorrent handshake with bounded timeout (blocks Slowloris)
    let mut hs = [0u8; 68];
    tokio::time::timeout(PEER_HANDSHAKE_TIMEOUT, stream.read_exact(&mut hs))
        .await
        .map_err(|_| {
            std::io::Error::new(std::io::ErrorKind::TimedOut, "peer handshake timeout")
        })??;
    if &hs[..20] != BT_PROTOCOL_HEADER {
        return Ok(());
    }
    let mut wire_ih = [0u8; 20];
    wire_ih.copy_from_slice(&hs[28..48]);

    let seed = {
        let map = state
            .seeds_by_wire_hash
            .lock()
            .expect("seeds_by_wire_hash lock poisoned");
        map.get(&wire_ih).cloned()
    };
    let Some(seed) = seed else {
        return Ok(());
    };

    // Respect Stealth mode, pause, and connection limits
    if state.stealth_active.load(Ordering::Acquire) {
        return Ok(());
    }
    let budget = *state.budget.lock().expect("budget lock poisoned");
    if budget.paused {
        return Ok(());
    }

    seed.connected_peers.fetch_add(1, Ordering::Relaxed);
    let _peer_guard = PeerCountGuard(Arc::clone(&seed));

    // Record IPv4 peer in ring buffer for BEP-11 PEX (Everyday mode only)
    if !state.stealth_active.load(Ordering::Acquire)
        && let SocketAddr::V4(v4) = addr
    {
        let mut rp = seed
            .recent_peers
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if !rp.contains(&v4) {
            if rp.len() >= 64 {
                rp.remove(0);
            }
            rp.push(v4);
        }
    }

    // 2. Send our 68-byte handshake (BEP-10 extension bit set; fresh random peer_id in Stealth mode)
    let mut reply_hs = [0u8; 68];
    reply_hs[..20].copy_from_slice(BT_PROTOCOL_HEADER);
    reply_hs[25] |= 0x10; // BEP-10 Extension Protocol
    reply_hs[28..48].copy_from_slice(&wire_ih);
    let my_peer_id = if state.stealth_active.load(Ordering::Acquire) {
        generate_peer_id(true)
    } else {
        *state.peer_id.lock().expect("peer_id lock poisoned")
    };
    reply_hs[48..68].copy_from_slice(&my_peer_id);
    tokio::time::timeout(PEER_WRITE_TIMEOUT, stream.write_all(&reply_hs))
        .await
        .map_err(|_| {
            std::io::Error::new(std::io::ErrorKind::TimedOut, "handshake write timeout")
        })??;

    // 2b. If peer advertises BEP-10 extensions, announce `ut_metadata` (+ `ut_pex` in Everyday mode)
    let peer_supports_bep10 = (hs[25] & 0x10) != 0;
    if peer_supports_bep10 && !seed.info_bytes.is_empty() {
        let mut m = BTreeMap::new();
        m.insert(
            b"ut_metadata".to_vec(),
            BencodeValue::Int(i64::from(LOCAL_UT_METADATA_ID)),
        );
        if !state.stealth_active.load(Ordering::Acquire) {
            m.insert(
                b"ut_pex".to_vec(),
                BencodeValue::Int(i64::from(LOCAL_UT_PEX_ID)),
            );
        }
        let mut ext_hs = BTreeMap::new();
        ext_hs.insert(b"m".to_vec(), BencodeValue::Dict(m));
        ext_hs.insert(
            b"metadata_size".to_vec(),
            BencodeValue::Int(seed.info_bytes.len() as i64),
        );
        let encoded = BencodeValue::Dict(ext_hs).encode();
        let frame_len = (2 + encoded.len()) as u32;
        tokio::time::timeout(PEER_WRITE_TIMEOUT, async {
            stream.write_all(&frame_len.to_be_bytes()).await?;
            stream.write_all(&[20u8, 0u8]).await?;
            stream.write_all(&encoded).await
        })
        .await
        .map_err(|_| {
            std::io::Error::new(std::io::ErrorKind::TimedOut, "ext handshake write timeout")
        })??;
    }

    // 3. Advertise pieces: BEP-16 super-seeding reveals one rare piece at a time; otherwise full bitfield
    let piece_count = seed.piece_count();
    if seed.super_seeding && budget.super_seed_rare && piece_count > 0 {
        let chosen = (seed.next_super_piece.fetch_add(1, Ordering::Relaxed) % piece_count) as u32;
        let mut have = [0u8; 9];
        have[..4].copy_from_slice(&5u32.to_be_bytes());
        have[4] = 4; // Have
        have[5..9].copy_from_slice(&chosen.to_be_bytes());
        tokio::time::timeout(PEER_WRITE_TIMEOUT, stream.write_all(&have))
            .await
            .map_err(|_| {
                std::io::Error::new(std::io::ErrorKind::TimedOut, "have write timeout")
            })??;
    } else if piece_count > 0 {
        let byte_len = piece_count.div_ceil(8) as usize;
        let mut bitfield = vec![0xFFu8; byte_len];
        let rem = (piece_count % 8) as usize;
        if rem != 0 {
            let last = bitfield.len() - 1;
            bitfield[last] = 0xFFu8 << (8 - rem);
        }
        let msg_len = (1 + byte_len) as u32;
        tokio::time::timeout(PEER_WRITE_TIMEOUT, async {
            stream.write_all(&msg_len.to_be_bytes()).await?;
            stream.write_all(&[5u8]).await?; // Bitfield
            stream.write_all(&bitfield).await
        })
        .await
        .map_err(|_| {
            std::io::Error::new(std::io::ErrorKind::TimedOut, "bitfield write timeout")
        })??;
    }

    // 4. Serve peer wire messages (BEP-3 + BEP-9 ut_metadata) with adaptive upload rate limiting
    let mut window_start = Instant::now();
    let mut window_bytes = 0u64;
    let mut peer_ut_metadata_id: u8 = LOCAL_UT_METADATA_ID;

    loop {
        if state.stealth_active.load(Ordering::Acquire) || seed.revoked.load(Ordering::Acquire) {
            break;
        }
        let mut len_buf = [0u8; 4];
        match tokio::time::timeout(PEER_IDLE_READ_TIMEOUT, stream.read_exact(&mut len_buf)).await {
            Ok(Ok(_)) => {}
            _ => break,
        }
        if state.stealth_active.load(Ordering::Acquire) || seed.revoked.load(Ordering::Acquire) {
            break;
        }
        let msg_len = u32::from_be_bytes(len_buf) as usize;
        if msg_len == 0 {
            continue; // keep-alive
        }
        if msg_len > 128 * 1024 {
            break;
        }
        let mut payload = vec![0u8; msg_len];
        tokio::time::timeout(PEER_IDLE_READ_TIMEOUT, stream.read_exact(&mut payload))
            .await
            .map_err(|_| {
                std::io::Error::new(std::io::ErrorKind::TimedOut, "peer frame read timeout")
            })??;

        // Re-check revocation, Stealth, and pause before servicing any inbound message
        let cur_budget = *state
            .budget
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if state.stealth_active.load(Ordering::Acquire)
            || seed.revoked.load(Ordering::Acquire)
            || cur_budget.paused
        {
            break;
        }

        match payload.as_slice() {
            // BEP-10 extended handshake: capture peer's `ut_metadata` & `ut_pex` extension IDs
            [20, 0, rest @ ..] => {
                if let Ok(val) = BencodeValue::decode(rest)
                    && let Some(m) = val
                        .as_dict()
                        .and_then(|d| d.get(b"m".as_slice()))
                        .and_then(BencodeValue::as_dict)
                {
                    if let Some(id) = m
                        .get(b"ut_metadata".as_slice())
                        .and_then(BencodeValue::as_int)
                        .and_then(|n| u8::try_from(n).ok())
                        .filter(|&n| n > 0)
                    {
                        peer_ut_metadata_id = id;
                    }
                    if !state.stealth_active.load(Ordering::Acquire)
                        && let Some(pex_id) = m
                            .get(b"ut_pex".as_slice())
                            .and_then(BencodeValue::as_int)
                            .and_then(|n| u8::try_from(n).ok())
                            .filter(|&n| n > 0)
                    {
                        let peers_snapshot: Vec<SocketAddrV4> = {
                            let rp = seed
                                .recent_peers
                                .lock()
                                .unwrap_or_else(std::sync::PoisonError::into_inner);
                            rp.iter()
                                .copied()
                                .filter(|p| SocketAddr::V4(*p) != addr)
                                .collect()
                        };
                        if !peers_snapshot.is_empty() {
                            let pex_payload =
                                uncentral_discovery::p2p::encode_pex_added_ipv4(&peers_snapshot);
                            let frame_len = (2 + pex_payload.len()) as u32;
                            let _ = tokio::time::timeout(PEER_WRITE_TIMEOUT, async {
                                stream.write_all(&frame_len.to_be_bytes()).await?;
                                stream.write_all(&[20u8, pex_id]).await?;
                                stream.write_all(&pex_payload).await
                            })
                            .await;
                        }
                    }
                }
            }
            // BEP-9 `ut_metadata` request (msg_type == 0) -> serve 16 KiB slice of `info_bytes`
            [20, ext_id, rest @ ..] if *ext_id == LOCAL_UT_METADATA_ID => {
                if let Ok(val) = BencodeValue::decode(rest)
                    && let Some(d) = val.as_dict()
                    && d.get(b"msg_type".as_slice()).and_then(BencodeValue::as_int) == Some(0)
                    && let Some(piece_idx) = d
                        .get(b"piece".as_slice())
                        .and_then(BencodeValue::as_int)
                        .and_then(|n| usize::try_from(n).ok())
                {
                    let total_size = seed.info_bytes.len();
                    let start = piece_idx.saturating_mul(UT_METADATA_PIECE_SIZE);
                    if start < total_size {
                        let end = (start + UT_METADATA_PIECE_SIZE).min(total_size);
                        let slice = &seed.info_bytes[start..end];
                        let mut hdr = BTreeMap::new();
                        hdr.insert(b"msg_type".to_vec(), BencodeValue::Int(1)); // data
                        hdr.insert(b"piece".to_vec(), BencodeValue::Int(piece_idx as i64));
                        hdr.insert(b"total_size".to_vec(), BencodeValue::Int(total_size as i64));
                        let hdr_bytes = BencodeValue::Dict(hdr).encode();
                        let frame_len = (2 + hdr_bytes.len() + slice.len()) as u32;
                        tokio::time::timeout(PEER_WRITE_TIMEOUT, async {
                            stream.write_all(&frame_len.to_be_bytes()).await?;
                            stream.write_all(&[20u8, peer_ut_metadata_id]).await?;
                            stream.write_all(&hdr_bytes).await?;
                            stream.write_all(slice).await
                        })
                        .await
                        .map_err(|_| {
                            std::io::Error::new(
                                std::io::ErrorKind::TimedOut,
                                "ut_metadata write timeout",
                            )
                        })??;
                    } else {
                        let mut rej = BTreeMap::new();
                        rej.insert(b"msg_type".to_vec(), BencodeValue::Int(2)); // reject
                        rej.insert(b"piece".to_vec(), BencodeValue::Int(piece_idx as i64));
                        let rej_bytes = BencodeValue::Dict(rej).encode();
                        let frame_len = (2 + rej_bytes.len()) as u32;
                        let _ = tokio::time::timeout(PEER_WRITE_TIMEOUT, async {
                            stream.write_all(&frame_len.to_be_bytes()).await?;
                            stream.write_all(&[20u8, peer_ut_metadata_id]).await?;
                            stream.write_all(&rej_bytes).await
                        })
                        .await;
                    }
                }
            }
            // Interested -> Unchoke
            [2, ..] => {
                let unchoke = [0u8, 0, 0, 1, 1];
                tokio::time::timeout(PEER_WRITE_TIMEOUT, stream.write_all(&unchoke))
                    .await
                    .map_err(|_| {
                        std::io::Error::new(std::io::ErrorKind::TimedOut, "unchoke write timeout")
                    })??;
            }
            // Request(piece_index, begin, length)
            [6, a0, a1, a2, a3, b0, b1, b2, b3, l0, l1, l2, l3] => {
                if state.stealth_active.load(Ordering::Acquire) {
                    break;
                }
                let cur_budget = *state
                    .budget
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                if cur_budget.paused {
                    break;
                }
                let idx = u32::from_be_bytes([*a0, *a1, *a2, *a3]);
                let begin = u32::from_be_bytes([*b0, *b1, *b2, *b3]);
                let req_len = u32::from_be_bytes([*l0, *l1, *l2, *l3]) as usize;

                let seed_for_io = Arc::clone(&seed);
                let block_opt = tokio::task::spawn_blocking(move || {
                    seed_for_io.read_block(idx, begin, req_len)
                })
                .await
                .ok()
                .flatten();

                if let Some(block) = block_opt {
                    // Token-bucket pacing to honor adaptive max_upload_bps
                    if cur_budget.max_upload_bps > 0 {
                        window_bytes += block.len() as u64;
                        let elapsed = window_start.elapsed();
                        let expected_secs =
                            (window_bytes as f64) / (cur_budget.max_upload_bps as f64);
                        if expected_secs > elapsed.as_secs_f64() {
                            let sleep_dur =
                                Duration::from_secs_f64(expected_secs - elapsed.as_secs_f64());
                            tokio::time::sleep(sleep_dur.min(Duration::from_secs(2))).await;
                        }
                        if window_start.elapsed() >= Duration::from_secs(1) {
                            window_start = Instant::now();
                            window_bytes = 0;
                        }
                    }

                    let piece_msg_len = (9 + block.len()) as u32;
                    tokio::time::timeout(PEER_WRITE_TIMEOUT, async {
                        stream.write_all(&piece_msg_len.to_be_bytes()).await?;
                        stream.write_all(&[7u8]).await?; // Piece
                        stream.write_all(&idx.to_be_bytes()).await?;
                        stream.write_all(&begin.to_be_bytes()).await?;
                        stream.write_all(&block).await
                    })
                    .await
                    .map_err(|_| {
                        std::io::Error::new(std::io::ErrorKind::TimedOut, "piece write timeout")
                    })??;

                    seed.uploaded_bytes
                        .fetch_add(block.len() as u64, Ordering::Relaxed);
                    state
                        .total_uploaded_bytes
                        .fetch_add(block.len() as u64, Ordering::Relaxed);
                }
            }
            _ => {}
        }
    }

    Ok(())
}

struct TotalConnGuard(Arc<SharedState>);
impl Drop for TotalConnGuard {
    fn drop(&mut self) {
        self.0.active_connections.fetch_sub(1, Ordering::AcqRel);
    }
}

struct PeerCountGuard(Arc<ActiveSeed>);
impl Drop for PeerCountGuard {
    fn drop(&mut self) {
        self.0.connected_peers.fetch_sub(1, Ordering::Relaxed);
    }
}

/// Validates a relative path from an untrusted download spec against traversal and escapes.
fn validate_download_rel_path(rel: &str) -> Result<PathBuf, TorrentEngineError> {
    if rel.is_empty() || rel.contains('\0') || rel.contains('\\') || rel.contains(':') {
        return Err(TorrentEngineError::DownloadFailed(format!(
            "unsafe download relative path rejected: {rel}"
        )));
    }
    let mut clean = PathBuf::new();
    for comp in Path::new(rel).components() {
        match comp {
            Component::Normal(seg) => {
                if seg.is_empty() {
                    return Err(TorrentEngineError::DownloadFailed(format!(
                        "empty path segment rejected: {rel}"
                    )));
                }
                clean.push(seg);
            }
            _ => {
                return Err(TorrentEngineError::DownloadFailed(format!(
                    "path traversal component rejected: {rel}"
                )));
            }
        }
    }
    if clean.as_os_str().is_empty() {
        return Err(TorrentEngineError::DownloadFailed(format!(
            "empty download relative path rejected: {rel}"
        )));
    }
    Ok(clean)
}

/// Restricts BEP-19 web-seed base URLs to parsed HTTPS (or true loopback HTTP for local tests),
/// rejecting lookalike domains like `http://localhost.attacker.com` or userinfo tricks.
fn validate_web_seed_base_url(base_url: &str) -> Result<(), TorrentEngineError> {
    let trimmed = base_url.trim();
    let parsed = url::Url::parse(trimmed).map_err(|_| {
        TorrentEngineError::DownloadFailed(format!("invalid BEP-19 web-seed URL: {trimmed}"))
    })?;
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(TorrentEngineError::DownloadFailed(format!(
            "rejected BEP-19 web-seed URL with userinfo: {trimmed}"
        )));
    }
    let allowed = match parsed.scheme() {
        "https" => parsed.host().is_some(),
        "http" => match parsed.host() {
            Some(url::Host::Domain(d)) => d.eq_ignore_ascii_case("localhost"),
            Some(url::Host::Ipv4(ip)) => ip.is_loopback(),
            Some(url::Host::Ipv6(ip)) => ip.is_loopback(),
            None => false,
        },
        _ => false,
    };
    if allowed {
        return Ok(());
    }
    Err(TorrentEngineError::DownloadFailed(format!(
        "rejected non-HTTPS BEP-19 web-seed URL scheme: {trimmed}"
    )))
}

/// BEP-14 Local Service Discovery (LSD) multicast loop.
/// Drops its UDP socket immediately whenever `udp_enabled` turns `false` (Stealth mode).
async fn run_lsd_beacon_loop(
    state: Arc<SharedState>,
    listen_port: u16,
    mut udp_rx: watch::Receiver<bool>,
) {
    let cookie: u32 = rand::rngs::OsRng.next_u32();
    loop {
        if !*udp_rx.borrow() {
            // Stealth active: hold ZERO UDP sockets and wait until Everyday mode returns
            if udp_rx.changed().await.is_err() {
                break;
            }
            continue;
        }

        let Ok(sock) = UdpSocket::bind("0.0.0.0:0").await else {
            tokio::time::sleep(Duration::from_secs(10)).await;
            continue;
        };

        loop {
            if !*udp_rx.borrow() {
                drop(sock);
                break;
            }
            let paused = state.budget.lock().expect("budget lock poisoned").paused;
            if !paused {
                let hashes: Vec<String> = {
                    let map = state
                        .seeds_by_wire_hash
                        .lock()
                        .expect("seeds_by_wire_hash lock poisoned");
                    map.keys().map(hex::encode).collect()
                };
                for ih in hashes {
                    let pkt = format!(
                        "BT-SEARCH * HTTP/1.1\r\nHost: 239.192.152.143:6771\r\nPort: {listen_port}\r\nInfohash: {ih}\r\ncookie: {cookie:08x}\r\n\r\n"
                    );
                    let _ = sock.send_to(pkt.as_bytes(), LSD_MULTICAST_ADDR).await;
                }
            }
            tokio::select! {
                () = tokio::time::sleep(Duration::from_secs(45)) => {}
                res = udp_rx.changed() => {
                    if res.is_err() {
                        return;
                    }
                    if !*udp_rx.borrow() {
                        drop(sock);
                        break;
                    }
                }
            }
        }
    }
}

/// WAN survivability loop: establishes NAT-PMP/UPnP TCP port forwarding and announces active
/// infohashes to Mainline DHT (BEP-5 `announce_peer`) plus embedded public trackers (BEP-15 UDP /
/// BEP-3 HTTP). Strictly disabled (0 sockets / 0 tracker requests) in Stealth.
async fn run_wan_dht_and_nat_loop(
    state: Arc<SharedState>,
    listen_port: u16,
    mut udp_rx: watch::Receiver<bool>,
) {
    const REANNOUNCE_INTERVAL: Duration = Duration::from_secs(900);
    let mut active_mapping: Option<uncentral_discovery::nat::NatMapping> = None;
    let mut last_nat_refresh: Option<Instant> = None;
    let mut last_announced: HashMap<(String, String), Instant> = HashMap::new();
    let seed_notify = Arc::clone(&state.seed_notify);

    // Brief startup grace so fast local tests and instant shutdowns never touch WAN routers
    tokio::select! {
        () = tokio::time::sleep(Duration::from_secs(3)) => {}
        res = udp_rx.changed() => {
            if res.is_err() {
                return;
            }
        }
    }

    loop {
        if !*udp_rx.borrow() {
            // Entering Stealth mode: immediately release any router port forward and hold 0 UDP sockets
            if let Some(m) = active_mapping.take() {
                uncentral_discovery::nat::unmap_tcp_port(&m).await;
            }
            last_nat_refresh = None;
            last_announced.clear();
            if udp_rx.changed().await.is_err() {
                break;
            }
            continue;
        }

        let paused = state
            .budget
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .paused;
        let mode = state
            .network_mode
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();

        if !paused && !mode.is_stealth() {
            let now = Instant::now();
            // Refresh NAT-PMP / UPnP TCP mapping at most every 15 minutes (30-minute lease)
            if last_nat_refresh.is_none_or(|t| now.duration_since(t) >= REANNOUNCE_INTERVAL) {
                if let Some(mapped) =
                    uncentral_discovery::nat::map_tcp_port(listen_port, 1800, &mode).await
                {
                    active_mapping = Some(mapped);
                }
                last_nat_refresh = Some(now);
            }
            let announce_port = active_mapping
                .as_ref()
                .map_or(listen_port, |m| m.external_port);
            let peer_id = *state
                .peer_id
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);

            // Snapshot active seeds and drop stale announce entries for removed/replaced models
            let active_seeds: Vec<Arc<ActiveSeed>> = {
                let map = state
                    .seeds_by_model_id
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                map.values().cloned().collect()
            };
            last_announced.retain(|(mid, ih_id), _| {
                active_seeds
                    .iter()
                    .any(|s| s.model_id == *mid && s.infohash.canonical_id() == *ih_id)
            });

            for seed in active_seeds {
                if !*udp_rx.borrow() {
                    break;
                }
                let key = (seed.model_id.clone(), seed.infohash.canonical_id());
                let prev = last_announced.get(&key).copied();
                if prev.is_some_and(|t| t.elapsed() < REANNOUNCE_INTERVAL) {
                    continue;
                }
                let first_announce = prev.is_none();
                last_announced.insert(key, Instant::now());

                // 1. Announce on Mainline DHT (BEP-5)
                let count = uncentral_discovery::p2p::announce_peer_dht(
                    seed.infohash,
                    announce_port,
                    &mode,
                    Duration::from_secs(5),
                )
                .await;
                if count > 0 {
                    debug!(
                        infohash = %seed.infohash.canonical_id(),
                        nodes = count,
                        port = announce_port,
                        "announced seed on Mainline DHT"
                    );
                }

                // 2. Announce to embedded public trackers (BEP-15 UDP / BEP-3 HTTP)
                let uploaded = seed.uploaded_bytes.load(Ordering::Relaxed);
                for tracker_url in &seed.trackers {
                    if !*udp_rx.borrow() {
                        break;
                    }
                    if let Some(res) = uncentral_discovery::p2p::announce_peer_tracker(
                        tracker_url,
                        seed.infohash,
                        &peer_id,
                        announce_port,
                        uploaded,
                        first_announce,
                        &mode,
                        Duration::from_secs(5),
                    )
                    .await
                    {
                        if res.seeders > 0 {
                            seed.estimated_seeders
                                .store(u64::from(res.seeders), Ordering::Relaxed);
                        }
                        info!(
                            model = %seed.model_id,
                            tracker = %tracker_url,
                            seeders = res.seeders,
                            leechers = res.leechers,
                            port = announce_port,
                            "announced seed on tracker"
                        );
                        // Once the primary UDP/HTTP tracker confirms registration, no need to
                        // hammer backup tiers for the same infohash in the same cycle.
                        break;
                    }
                }
            }
        }

        tokio::select! {
            () = tokio::time::sleep(REANNOUNCE_INTERVAL) => {}
            () = seed_notify.notified() => {
                // Brief coalesce so batch startup additions announce together cleanly.
                tokio::time::sleep(Duration::from_secs(2)).await;
            }
            res = udp_rx.changed() => {
                if res.is_err() {
                    if let Some(m) = active_mapping.take() {
                        uncentral_discovery::nat::unmap_tcp_port(&m).await;
                    }
                    return;
                }
            }
        }
    }
}

fn generate_peer_id(anonymous: bool) -> [u8; 20] {
    let mut id = [0u8; 20];
    rand::rngs::OsRng.fill_bytes(&mut id);
    if !anonymous {
        id[..8].copy_from_slice(b"-UC0010-");
    }
    id
}

fn build_aligned_slices(
    torrent_bytes: &[u8],
    file_paths: &[(String, PathBuf)],
) -> Result<(Vec<MappedSlice>, u64), TorrentEngineError> {
    let by_rel: HashMap<&str, &PathBuf> = file_paths
        .iter()
        .map(|(rel, p)| (rel.as_str(), p))
        .collect();

    if let Ok(root) = BencodeValue::decode(torrent_bytes)
        && let Some(info) = root
            .as_dict()
            .and_then(|d| d.get(b"info".as_slice()))
            .and_then(BencodeValue::as_dict)
        && let Some(files_list) = info
            .get(b"files".as_slice())
            .and_then(BencodeValue::as_list)
    {
        let mut slices = Vec::with_capacity(files_list.len());
        let mut total_length = 0u64;
        let mut all_resolved = true;

        for item in files_list {
            let Some(fdict) = item.as_dict() else {
                all_resolved = false;
                break;
            };
            let Some(len) = fdict
                .get(b"length".as_slice())
                .and_then(BencodeValue::as_int)
                .filter(|&n| n >= 0)
            else {
                all_resolved = false;
                break;
            };
            let len = len as u64;
            let Some(path_elems) = fdict
                .get(b"path".as_slice())
                .and_then(BencodeValue::as_list)
            else {
                all_resolved = false;
                break;
            };
            let rel: String = path_elems
                .iter()
                .filter_map(|v| v.as_bytes().and_then(|b| std::str::from_utf8(b).ok()))
                .collect::<Vec<_>>()
                .join("/");
            let is_pad = fdict
                .get(b"attr".as_slice())
                .and_then(BencodeValue::as_bytes)
                .is_some_and(|a| a.contains(&b'p'))
                || rel.starts_with(".pad/");
            if is_pad {
                slices.push(MappedSlice {
                    source: SliceSource::ZeroPad,
                    length: len,
                });
                total_length = total_length.saturating_add(len);
            } else if let Some(disk_path) = by_rel.get(rel.as_str()) {
                slices.push(MappedSlice {
                    source: SliceSource::File((*disk_path).clone()),
                    length: len,
                });
                total_length = total_length.saturating_add(len);
            } else {
                all_resolved = false;
                break;
            }
        }

        if all_resolved && !slices.is_empty() {
            return Ok((slices, total_length));
        }
    }

    let mut slices = Vec::with_capacity(file_paths.len());
    let mut total_length = 0u64;
    for (_rel, disk_path) in file_paths {
        let meta = std::fs::metadata(disk_path)?;
        let len = meta.len();
        total_length = total_length.saturating_add(len);
        slices.push(MappedSlice {
            source: SliceSource::File(disk_path.clone()),
            length: len,
        });
    }
    Ok((slices, total_length))
}

fn extract_piece_length(torrent_bytes: &[u8]) -> Option<u64> {
    let root = BencodeValue::decode(torrent_bytes).ok()?;
    let pl = root
        .as_dict()?
        .get(b"info".as_slice())?
        .as_dict()?
        .get(b"piece length".as_slice())?
        .as_int()?;
    (pl > 0).then_some(pl as u64)
}

#[cfg(test)]
mod tests {
    use super::*;
    use uncentral_core::{
        DetectedModel, LicensePolicy, ModelEcosystem, ModelFile, StealthConfig, VerificationStatus,
    };
    use uncentral_hasher::synthesize_hybrid_torrent;

    #[tokio::test]
    async fn real_bittorrent_peer_wire_handshake_and_piece_upload() {
        let tmp = tempfile::tempdir().unwrap();
        let fpath = tmp.path().join("model.safetensors");
        let payload = vec![0x5Au8; 65_536];
        std::fs::write(&fpath, &payload).unwrap();

        let model = DetectedModel {
            id: String::from("hf:test/tiny@1"),
            display_name: String::from("test/tiny"),
            hf_repo_id: Some(String::from("test/tiny")),
            hf_revision: Some(String::from("1")),
            architecture: None,
            ecosystem: ModelEcosystem::HuggingFace,
            root_path: tmp.path().to_path_buf(),
            files: vec![ModelFile {
                relative_path: String::from("model.safetensors"),
                disk_path: fpath.clone(),
                size_bytes: payload.len() as u64,
                mtime_ns: 1,
                official_sha256: None,
                blake3_hex: None,
                computed_sha256: None,
            }],
            total_bytes: payload.len() as u64,
            license: LicensePolicy::AutoSeedPermissive {
                spdx_id: String::from("MIT"),
            },
            verification: VerificationStatus::HashedLocalOnly { hashed_files: 1 },
            infohash: None,
            web_seed_url: None,
            seeding_enabled: true,
        };
        let synth = synthesize_hybrid_torrent(&model, None).unwrap();

        let engine = NativeSwarmEngine::start(0, false).await.unwrap();
        engine
            .add_seed(SeedSpec {
                model_id: model.id.clone(),
                infohash: synth.infohash,
                torrent_bytes: synth.torrent_bytes,
                file_paths: vec![(String::from("model.safetensors"), fpath)],
                web_seed_url: None,
                super_seeding: false,
            })
            .unwrap();

        let mut peer = TcpStream::connect(("127.0.0.1", engine.listen_port()))
            .await
            .unwrap();

        // Send BitTorrent handshake
        let mut hs = [0u8; 68];
        hs[..20].copy_from_slice(BT_PROTOCOL_HEADER);
        hs[28..48].copy_from_slice(synth.infohash.v1.unwrap().as_bytes());
        hs[48..68].copy_from_slice(b"-TEST01-123456789012");
        peer.write_all(&hs).await.unwrap();

        // Read server handshake
        let mut reply_hs = [0u8; 68];
        peer.read_exact(&mut reply_hs).await.unwrap();
        assert_eq!(&reply_hs[28..48], synth.infohash.v1.unwrap().as_bytes());

        // Read Bitfield message
        let mut len_buf = [0u8; 4];
        peer.read_exact(&mut len_buf).await.unwrap();
        let bf_len = u32::from_be_bytes(len_buf) as usize;
        let mut bf_msg = vec![0u8; bf_len];
        peer.read_exact(&mut bf_msg).await.unwrap();
        assert_eq!(bf_msg[0], 5);

        // Send Interested
        peer.write_all(&[0, 0, 0, 1, 2]).await.unwrap();
        // Read Unchoke
        let mut unchoke = [0u8; 5];
        peer.read_exact(&mut unchoke).await.unwrap();
        assert_eq!(unchoke, [0, 0, 0, 1, 1]);

        // Request 16 KiB block from piece 0 offset 0
        let mut req = [0u8; 17];
        req[..4].copy_from_slice(&13u32.to_be_bytes());
        req[4] = 6;
        req[5..9].copy_from_slice(&0u32.to_be_bytes());
        req[9..13].copy_from_slice(&0u32.to_be_bytes());
        req[13..17].copy_from_slice(&16_384u32.to_be_bytes());
        peer.write_all(&req).await.unwrap();

        // Read Piece frame
        peer.read_exact(&mut len_buf).await.unwrap();
        let piece_msg_len = u32::from_be_bytes(len_buf) as usize;
        let mut piece_msg = vec![0u8; piece_msg_len];
        peer.read_exact(&mut piece_msg).await.unwrap();
        assert_eq!(piece_msg[0], 7);
        assert_eq!(&piece_msg[9..], &payload[..16_384]);

        let metrics = engine.metrics();
        assert_eq!(metrics.total_uploaded_bytes, 16_384);
        assert!(!metrics.stealth_active);
        assert!(!metrics.udp_disabled);

        // Switching to Stealth mode MUST disable UDP and drop direct clearnet inbound TCP peers
        engine
            .set_network_mode(NetworkMode::Stealth(StealthConfig::default()))
            .unwrap();
        let m2 = engine.metrics();
        assert!(m2.stealth_active);
        assert!(m2.udp_disabled);

        let mut stealth_peer = TcpStream::connect(("127.0.0.1", engine.listen_port()))
            .await
            .unwrap();
        let _ = stealth_peer.write_all(&hs).await;
        let mut stealth_reply = [0u8; 68];
        let res = tokio::time::timeout(
            Duration::from_secs(2),
            stealth_peer.read_exact(&mut stealth_reply),
        )
        .await;
        assert!(
            matches!(res, Ok(Err(_))),
            "stealth mode must close direct inbound clearnet peer connections immediately"
        );
    }

    #[test]
    fn rejects_path_traversal_and_unsafe_web_seed_schemes() {
        assert!(validate_download_rel_path("../etc/passwd").is_err());
        assert!(validate_download_rel_path("/etc/passwd").is_err());
        assert!(validate_download_rel_path("sub/../../escape.bin").is_err());
        assert!(validate_download_rel_path("win\\path.bin").is_err());
        assert!(validate_download_rel_path("C:evil.bin").is_err());
        assert!(validate_download_rel_path("nested/weights.safetensors").is_ok());

        assert!(validate_web_seed_base_url("file:///etc/passwd").is_err());
        assert!(validate_web_seed_base_url("http://untrusted.example/model").is_err());
        assert!(validate_web_seed_base_url("https://huggingface.co/org/repo/resolve/main").is_ok());
        assert!(validate_web_seed_base_url("http://127.0.0.1:9999/test").is_ok());
    }

    #[tokio::test]
    async fn stealth_boot_never_opens_udp_and_rejects_clearnet_peers() {
        let engine = NativeSwarmEngine::start(0, true).await.unwrap();
        let m = engine.metrics();
        assert!(m.stealth_active);
        assert!(m.udp_disabled);

        let mut peer = TcpStream::connect(("127.0.0.1", engine.listen_port()))
            .await
            .unwrap();
        let _ = peer.write_all(&[0u8; 68]).await;
        let mut buf = [0u8; 68];
        let res = tokio::time::timeout(Duration::from_secs(2), peer.read_exact(&mut buf)).await;
        assert!(
            matches!(res, Ok(Err(_))),
            "stealth-booted seeder must drop direct clearnet inbound connections from t=0"
        );
    }

    #[tokio::test]
    async fn end_to_end_hf_offline_magnet_ut_metadata_and_multifile_dataset_download() {
        // Simulates Hugging Face being 100% offline: peer B has ONLY the infohash + peer A's
        // address (no .torrent file, no HF API). Peer B fetches `info` via BEP-9 `ut_metadata`,
        // verifies SHA-1/SHA-256, checks dataset anti-malware rules, downloads all pieces across
        // BEP-47 padded multi-file boundaries, and verifies every file byte-for-byte.
        let seed_dir = tempfile::tempdir().unwrap();
        let pq_path = seed_dir.path().join("train-00000.parquet");
        let jl_path = seed_dir.path().join("eval.jsonl");
        let mut pq_bytes = Vec::from(&b"PAR1"[..]);
        pq_bytes.extend(vec![0x42u8; 70_000]);
        pq_bytes.extend_from_slice(b"PAR1");
        let jl_bytes = b"{\"text\":\"decentralized open data survives hf outages\"}\n".repeat(400);
        std::fs::write(&pq_path, &pq_bytes).unwrap();
        std::fs::write(&jl_path, &jl_bytes).unwrap();

        let dataset = DetectedModel {
            id: String::from("hf-dataset:open/tiny-corpus@rev1"),
            display_name: String::from("dataset:open/tiny-corpus"),
            hf_repo_id: Some(String::from("open/tiny-corpus")),
            hf_revision: Some(String::from("rev1")),
            architecture: Some(String::from("dataset")),
            ecosystem: ModelEcosystem::HuggingFaceDataset,
            root_path: seed_dir.path().to_path_buf(),
            files: vec![
                ModelFile {
                    relative_path: String::from("train-00000.parquet"),
                    disk_path: pq_path.clone(),
                    size_bytes: pq_bytes.len() as u64,
                    mtime_ns: 1,
                    official_sha256: None,
                    blake3_hex: None,
                    computed_sha256: None,
                },
                ModelFile {
                    relative_path: String::from("eval.jsonl"),
                    disk_path: jl_path.clone(),
                    size_bytes: jl_bytes.len() as u64,
                    mtime_ns: 1,
                    official_sha256: None,
                    blake3_hex: None,
                    computed_sha256: None,
                },
            ],
            total_bytes: (pq_bytes.len() + jl_bytes.len()) as u64,
            license: LicensePolicy::AutoSeedPermissive {
                spdx_id: String::from("CC-BY-4.0"),
            },
            verification: VerificationStatus::HashedLocalOnly { hashed_files: 2 },
            infohash: None,
            web_seed_url: None,
            seeding_enabled: true,
        };

        let synth = synthesize_hybrid_torrent(&dataset, None).unwrap();
        let seeder = NativeSwarmEngine::start(0, false).await.unwrap();
        seeder
            .add_seed(SeedSpec {
                model_id: dataset.id.clone(),
                infohash: synth.infohash,
                torrent_bytes: synth.torrent_bytes,
                file_paths: vec![
                    (String::from("train-00000.parquet"), pq_path),
                    (String::from("eval.jsonl"), jl_path),
                ],
                web_seed_url: None,
                super_seeding: false,
            })
            .unwrap();

        let peer_addr: SocketAddr = format!("127.0.0.1:{}", seeder.listen_port())
            .parse()
            .unwrap();
        let dl_dir = tempfile::tempdir().unwrap();
        let downloaded = uncentral_discovery::p2p::download_from_peers(
            synth.infohash,
            &[peer_addr],
            None,
            dl_dir.path(),
            true,
            &NetworkMode::Everyday,
        )
        .await
        .expect("HF-offline magnet ut_metadata + BEP-3 download must succeed");

        assert_eq!(downloaded.files.len(), 2);
        assert_eq!(downloaded.peers_used, 1);
        assert_eq!(
            std::fs::read(dl_dir.path().join("train-00000.parquet")).unwrap(),
            pq_bytes
        );
        assert_eq!(
            std::fs::read(dl_dir.path().join("eval.jsonl")).unwrap(),
            jl_bytes
        );
    }

    #[tokio::test]
    async fn end_to_end_parallel_multi_peer_swarm_with_bep52_verification() {
        use uncentral_core::{
            DetectedModel, LicensePolicy, ModelEcosystem, ModelFile, VerificationStatus,
        };
        use uncentral_hasher::synthesize_hybrid_torrent;

        let seed_dir = tempfile::tempdir().unwrap();
        // ~1.5 MiB weight file across multiple 256 KiB pieces (PirateFaceCompat / small tier)
        let mut weights = vec![0u8; 6 * 262_144 + 777];
        for (i, b) in weights.iter_mut().enumerate() {
            *b = ((i * 31 + 17) & 0xFF) as u8;
        }
        let weights_path = seed_dir.path().join("model.safetensors");
        std::fs::write(&weights_path, &weights).unwrap();

        let model = DetectedModel {
            id: String::from("hf:org/multi-peer@main"),
            display_name: String::from("org/multi-peer"),
            hf_repo_id: Some(String::from("org/multi-peer")),
            hf_revision: Some(String::from("main")),
            architecture: Some(String::from("qwen2")),
            ecosystem: ModelEcosystem::HuggingFace,
            root_path: seed_dir.path().to_path_buf(),
            files: vec![ModelFile {
                relative_path: String::from("model.safetensors"),
                disk_path: weights_path.clone(),
                size_bytes: weights.len() as u64,
                mtime_ns: 1,
                official_sha256: None,
                blake3_hex: None,
                computed_sha256: None,
            }],
            total_bytes: weights.len() as u64,
            license: LicensePolicy::AutoSeedPermissive {
                spdx_id: String::from("Apache-2.0"),
            },
            verification: VerificationStatus::HashedLocalOnly { hashed_files: 1 },
            infohash: None,
            web_seed_url: None,
            seeding_enabled: true,
        };

        let synth = synthesize_hybrid_torrent(&model, None).unwrap();

        // Spawn 2 independent seeders hosting the same hybrid v1+v2 torrent
        let seeder_a = NativeSwarmEngine::start(0, false).await.unwrap();
        let seeder_b = NativeSwarmEngine::start(0, false).await.unwrap();
        for seeder in [&seeder_a, &seeder_b] {
            seeder
                .add_seed(SeedSpec {
                    model_id: model.id.clone(),
                    infohash: synth.infohash,
                    torrent_bytes: synth.torrent_bytes.clone(),
                    file_paths: vec![(String::from("model.safetensors"), weights_path.clone())],
                    web_seed_url: None,
                    super_seeding: false,
                })
                .unwrap();
        }

        let peers: Vec<SocketAddr> = vec![
            format!("127.0.0.1:{}", seeder_a.listen_port())
                .parse()
                .unwrap(),
            format!("127.0.0.1:{}", seeder_b.listen_port())
                .parse()
                .unwrap(),
        ];

        let dl_dir = tempfile::tempdir().unwrap();
        let res = uncentral_discovery::p2p::download_from_peers(
            synth.infohash,
            &peers,
            None,
            dl_dir.path(),
            false,
            &NetworkMode::Everyday,
        )
        .await
        .expect("parallel multi-peer BEP-9 + BEP-3 + BEP-52 download must succeed");

        assert_eq!(res.files.len(), 1);
        assert!(res.peers_used >= 1);
        assert_eq!(
            std::fs::read(dl_dir.path().join("model.safetensors")).unwrap(),
            weights
        );
    }
}
