//! Opt-in pure-Rust IPFS P2P node (`libp2p` TCP+QUIC + Noise + Yamux + Identify + Amino Kademlia
//! DHT + Bitswap 1.2.0) running inside the sandboxed `uncentral-seeder` worker.
//!
//! Security boundary:
//! - Strictly disabled (zero UDP/QUIC/TCP listeners) when `NetworkMode::Stealth` is active.
//! - Reads all model blocks zero-copy from read-only local files via compact `.uipfs` indices.
//! - Has zero access to OS KeyVault, Ed25519 contribution identity, or the encrypted SQLite DB.

use anyhow::Result;
use uncentral_core::NetworkMode;

/// Snapshot of live embedded IPFS P2P node metrics.
#[derive(Debug, Clone, Default)]
pub struct IpfsP2pMetrics {
    pub active: bool,
    pub peer_id: Option<String>,
    pub listen_addrs: Vec<String>,
    pub uploaded_bytes: u64,
    pub connected_peers: u32,
    pub hosted_cids: Vec<(String, String)>,
}

/// Returns true when `uncentral-seeder` was compiled with `--features ipfs-p2p`.
pub const fn is_ipfs_p2p_compiled() -> bool {
    cfg!(feature = "ipfs-p2p")
}

#[cfg(not(feature = "ipfs-p2p"))]
mod imp {
    use std::path::{Path, PathBuf};

    use super::{IpfsP2pMetrics, NetworkMode, Result};

    #[derive(Debug, Default)]
    pub struct EmbeddedIpfsNode;

    impl EmbeddedIpfsNode {
        pub fn start(_port: u16, _stealth: bool) -> Result<Self> {
            Ok(Self)
        }

        pub fn set_network_mode(&self, _mode: &NetworkMode) {}

        pub fn apply_budget(&self, _paused: bool, _max_upload_bps: u64) {}

        pub fn add_seed(
            &self,
            _model_id: String,
            _root_cid: &str,
            _index_path: &Path,
            _file_paths: Vec<(String, PathBuf)>,
        ) -> Result<()> {
            Ok(())
        }

        pub fn remove_seed(&self, _model_id: &str) {}

        pub fn metrics(&self) -> IpfsP2pMetrics {
            IpfsP2pMetrics::default()
        }
    }
}

#[cfg(feature = "ipfs-p2p")]
mod imp {
    use std::collections::HashMap;
    use std::io;
    use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
    use std::sync::{Arc, RwLock};
    use std::time::Duration;

    use anyhow::Context;
    use async_trait::async_trait;
    use futures_util::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, StreamExt};
    use libp2p::kad::store::MemoryStore;
    use libp2p::request_response::{self, ProtocolSupport};
    use libp2p::swarm::{NetworkBehaviour, SwarmEvent};
    use libp2p::{
        Multiaddr, PeerId, StreamProtocol, SwarmBuilder, identify, kad, noise, ping, tcp, yamux,
    };
    use sha2::Digest;
    use tokio::sync::mpsc;
    use tracing::{debug, info};
    use uncentral_ipfs::cid::{Cid, read_uvarint, write_uvarint};
    use uncentral_ipfs::{HostedIpfsModel, UnixFsIndex};

    use std::path::{Path, PathBuf};

    use super::{IpfsP2pMetrics, NetworkMode, Result};

    const MAX_BITSWAP_FRAME: usize = 8 * 1024 * 1024;
    const MAX_WANTS_PER_REQUEST: usize = 64;
    const MAX_RESPONSE_BYTES: usize = 4 * 1024 * 1024;
    const AMINO_BOOTSTRAPPERS: &[(&str, &str)] = &[
        (
            "QmNnooDu7bfjPFoTZYxMNLWUQJyrVwtbZg5gBMjTezGAJN",
            "/dnsaddr/bootstrap.libp2p.io",
        ),
        (
            "QmQCU2EcMqAqQPR2i9bChDtGNJchTbq5TbXJJ16u19uLTa",
            "/dnsaddr/bootstrap.libp2p.io",
        ),
        (
            "QmbLHAnMoJPWSCR5Zhtx6BHJX9KiKNN6tpvbUcqanj75Nb",
            "/dnsaddr/bootstrap.libp2p.io",
        ),
        (
            "QmcZf59bWwK5XFi76CZX8cbJ4BhTzzA3gU1ZjYZcYW3dwt",
            "/dnsaddr/bootstrap.libp2p.io",
        ),
    ];

    /// Decoded Bitswap 1.2.0 wire message (`bitswap_pb`).
    #[derive(Debug, Clone, Default)]
    pub struct BitswapMessage {
        pub wants: Vec<BitswapWantEntry>,
        pub blocks: Vec<(Cid, Vec<u8>)>,
        pub presences: Vec<(Cid, bool)>,
    }

    #[derive(Debug, Clone)]
    pub struct BitswapWantEntry {
        pub cid: Cid,
        pub cancel: bool,
        pub want_have: bool,
        pub send_dont_have: bool,
    }

    impl BitswapMessage {
        pub fn encode(&self) -> Vec<u8> {
            let mut out = Vec::new();
            // field 1: wantlist
            if !self.wants.is_empty() {
                let mut wl = Vec::new();
                for w in &self.wants {
                    let mut entry = Vec::new();
                    let cid_bytes = w.cid.to_bytes();
                    entry.push(0x0a);
                    write_uvarint(cid_bytes.len() as u64, &mut entry);
                    entry.extend_from_slice(&cid_bytes);
                    // priority = 1
                    entry.push(0x10);
                    write_uvarint(1, &mut entry);
                    if w.cancel {
                        entry.push(0x18);
                        entry.push(1);
                    }
                    if w.want_have {
                        entry.push(0x20);
                        entry.push(1);
                    }
                    if w.send_dont_have {
                        entry.push(0x28);
                        entry.push(1);
                    }
                    wl.push(0x0a);
                    write_uvarint(entry.len() as u64, &mut wl);
                    wl.extend_from_slice(&entry);
                }
                out.push(0x0a);
                write_uvarint(wl.len() as u64, &mut out);
                out.extend_from_slice(&wl);
            }
            // field 3: payload (Bitswap 1.1+ Block { prefix, data })
            for (cid, data) in &self.blocks {
                let cid_bytes = cid.to_bytes();
                let prefix_len = cid_bytes.len().saturating_sub(32);
                let prefix = &cid_bytes[..prefix_len];
                let mut blk = Vec::with_capacity(prefix.len() + data.len() + 16);
                blk.push(0x0a);
                write_uvarint(prefix.len() as u64, &mut blk);
                blk.extend_from_slice(prefix);
                blk.push(0x12);
                write_uvarint(data.len() as u64, &mut blk);
                blk.extend_from_slice(data);
                out.push(0x1a);
                write_uvarint(blk.len() as u64, &mut out);
                out.extend_from_slice(&blk);
            }
            // field 4: blockPresences (Bitswap 1.2)
            for (cid, have) in &self.presences {
                let cid_bytes = cid.to_bytes();
                let mut pres = Vec::with_capacity(cid_bytes.len() + 8);
                pres.push(0x0a);
                write_uvarint(cid_bytes.len() as u64, &mut pres);
                pres.extend_from_slice(&cid_bytes);
                pres.push(0x10);
                pres.push(u8::from(!*have)); // 0 = Have, 1 = DontHave
                out.push(0x22);
                write_uvarint(pres.len() as u64, &mut out);
                out.extend_from_slice(&pres);
            }
            out
        }

        pub fn decode(buf: &[u8]) -> Result<Self, io::Error> {
            let mut msg = Self::default();
            let mut pos = 0usize;
            while pos < buf.len() {
                let (tag, n) = read_uvarint(&buf[pos..])
                    .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
                pos += n;
                let field_num = tag >> 3;
                let wire_type = tag & 0x07;
                if wire_type == 2 {
                    let (len, n) = read_uvarint(&buf[pos..])
                        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
                    pos += n;
                    let len = usize::try_from(len).unwrap_or(usize::MAX);
                    if buf.len().saturating_sub(pos) < len {
                        return Err(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            "truncated Bitswap message",
                        ));
                    }
                    let slice = &buf[pos..pos + len];
                    pos += len;
                    match field_num {
                        1 => decode_wantlist(slice, &mut msg.wants),
                        3 => {
                            if let Some((cid, data)) = decode_payload_block(slice) {
                                msg.blocks.push((cid, data));
                            }
                        }
                        4 => {
                            if let Some((cid, have)) = decode_presence(slice) {
                                msg.presences.push((cid, have));
                            }
                        }
                        _ => {}
                    }
                } else if wire_type == 0 {
                    let (_, n) = read_uvarint(&buf[pos..])
                        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
                    pos += n;
                } else {
                    break;
                }
            }
            Ok(msg)
        }
    }

    fn decode_wantlist(buf: &[u8], out: &mut Vec<BitswapWantEntry>) {
        let mut pos = 0usize;
        while pos < buf.len() {
            let Ok((tag, n)) = read_uvarint(&buf[pos..]) else {
                break;
            };
            pos += n;
            let field_num = tag >> 3;
            let wire_type = tag & 0x07;
            if field_num == 1 && wire_type == 2 {
                let Ok((len, n)) = read_uvarint(&buf[pos..]) else {
                    break;
                };
                pos += n;
                let len = len as usize;
                if buf.len().saturating_sub(pos) < len {
                    break;
                }
                if let Some(entry) = decode_want_entry(&buf[pos..pos + len]) {
                    out.push(entry);
                }
                pos += len;
            } else if wire_type == 0 {
                let Ok((_, n)) = read_uvarint(&buf[pos..]) else {
                    break;
                };
                pos += n;
            } else if wire_type == 2 {
                let Ok((len, n)) = read_uvarint(&buf[pos..]) else {
                    break;
                };
                pos += n + (len as usize);
            } else {
                break;
            }
        }
    }

    fn decode_want_entry(buf: &[u8]) -> Option<BitswapWantEntry> {
        let mut pos = 0usize;
        let mut cid = None;
        let mut cancel = false;
        let mut want_have = false;
        let mut send_dont_have = false;
        while pos < buf.len() {
            let (tag, n) = read_uvarint(&buf[pos..]).ok()?;
            pos += n;
            let field_num = tag >> 3;
            let wire_type = tag & 0x07;
            match (field_num, wire_type) {
                (1, 2) => {
                    let (len, n) = read_uvarint(&buf[pos..]).ok()?;
                    pos += n;
                    let len = len as usize;
                    if buf.len().saturating_sub(pos) < len {
                        return None;
                    }
                    cid = Cid::from_bytes(&buf[pos..pos + len]).ok();
                    pos += len;
                }
                (3, 0) => {
                    let (v, n) = read_uvarint(&buf[pos..]).ok()?;
                    pos += n;
                    cancel = v != 0;
                }
                (4, 0) => {
                    let (v, n) = read_uvarint(&buf[pos..]).ok()?;
                    pos += n;
                    want_have = v == 1;
                }
                (5, 0) => {
                    let (v, n) = read_uvarint(&buf[pos..]).ok()?;
                    pos += n;
                    send_dont_have = v != 0;
                }
                (_, 0) => {
                    let (_, n) = read_uvarint(&buf[pos..]).ok()?;
                    pos += n;
                }
                (_, 2) => {
                    let (len, n) = read_uvarint(&buf[pos..]).ok()?;
                    pos += n + (len as usize);
                }
                _ => break,
            }
        }
        Some(BitswapWantEntry {
            cid: cid?,
            cancel,
            want_have,
            send_dont_have,
        })
    }

    fn decode_payload_block(buf: &[u8]) -> Option<(Cid, Vec<u8>)> {
        let mut pos = 0usize;
        let mut prefix = Vec::new();
        let mut data = Vec::new();
        while pos < buf.len() {
            let (tag, n) = read_uvarint(&buf[pos..]).ok()?;
            pos += n;
            let field_num = tag >> 3;
            let wire_type = tag & 0x07;
            if wire_type == 2 {
                let (len, n) = read_uvarint(&buf[pos..]).ok()?;
                pos += n;
                let len = len as usize;
                if buf.len().saturating_sub(pos) < len {
                    return None;
                }
                match field_num {
                    1 => prefix = buf[pos..pos + len].to_vec(),
                    2 => data = buf[pos..pos + len].to_vec(),
                    _ => {}
                }
                pos += len;
            } else if wire_type == 0 {
                let (_, n) = read_uvarint(&buf[pos..]).ok()?;
                pos += n;
            } else {
                break;
            }
        }
        let digest: [u8; 32] = sha2::Digest::finalize(sha2::Sha256::new_with_prefix(&data)).into();
        let mut full_cid = prefix;
        full_cid.extend_from_slice(&digest);
        let cid = Cid::from_bytes(&full_cid).ok()?;
        Some((cid, data))
    }

    fn decode_presence(buf: &[u8]) -> Option<(Cid, bool)> {
        let mut pos = 0usize;
        let mut cid = None;
        let mut have = true;
        while pos < buf.len() {
            let (tag, n) = read_uvarint(&buf[pos..]).ok()?;
            pos += n;
            let field_num = tag >> 3;
            let wire_type = tag & 0x07;
            match (field_num, wire_type) {
                (1, 2) => {
                    let (len, n) = read_uvarint(&buf[pos..]).ok()?;
                    pos += n;
                    let len = len as usize;
                    if buf.len().saturating_sub(pos) < len {
                        return None;
                    }
                    cid = Cid::from_bytes(&buf[pos..pos + len]).ok();
                    pos += len;
                }
                (2, 0) => {
                    let (v, n) = read_uvarint(&buf[pos..]).ok()?;
                    pos += n;
                    have = v == 0;
                }
                _ => break,
            }
        }
        Some((cid?, have))
    }

    #[derive(Debug, Clone, Default)]
    struct BitswapCodec;

    #[async_trait]
    impl request_response::Codec for BitswapCodec {
        type Protocol = StreamProtocol;
        type Request = BitswapMessage;
        type Response = BitswapMessage;

        async fn read_request<T>(
            &mut self,
            _: &Self::Protocol,
            io: &mut T,
        ) -> io::Result<Self::Request>
        where
            T: AsyncRead + Unpin + Send,
        {
            read_length_prefixed_bitswap(io).await
        }

        async fn read_response<T>(
            &mut self,
            _: &Self::Protocol,
            io: &mut T,
        ) -> io::Result<Self::Response>
        where
            T: AsyncRead + Unpin + Send,
        {
            read_length_prefixed_bitswap(io).await
        }

        async fn write_request<T>(
            &mut self,
            _: &Self::Protocol,
            io: &mut T,
            req: Self::Request,
        ) -> io::Result<()>
        where
            T: AsyncWrite + Unpin + Send,
        {
            write_length_prefixed_bitswap(io, &req).await
        }

        async fn write_response<T>(
            &mut self,
            _: &Self::Protocol,
            io: &mut T,
            res: Self::Response,
        ) -> io::Result<()>
        where
            T: AsyncWrite + Unpin + Send,
        {
            write_length_prefixed_bitswap(io, &res).await
        }
    }

    async fn read_length_prefixed_bitswap<T: AsyncRead + Unpin>(
        io: &mut T,
    ) -> io::Result<BitswapMessage> {
        let mut len_val = 0u64;
        let mut shift = 0u32;
        loop {
            let mut b = [0u8; 1];
            io.read_exact(&mut b).await?;
            if shift >= 64 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "Bitswap length varint overflow",
                ));
            }
            len_val |= u64::from(b[0] & 0x7f) << shift;
            if (b[0] & 0x80) == 0 {
                break;
            }
            shift += 7;
        }
        let len = usize::try_from(len_val).unwrap_or(usize::MAX);
        if len > MAX_BITSWAP_FRAME {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "Bitswap frame exceeds limit",
            ));
        }
        let mut buf = vec![0u8; len];
        io.read_exact(&mut buf).await?;
        BitswapMessage::decode(&buf)
    }

    async fn write_length_prefixed_bitswap<T: AsyncWrite + Unpin>(
        io: &mut T,
        msg: &BitswapMessage,
    ) -> io::Result<()> {
        let encoded = msg.encode();
        let mut prefix = Vec::with_capacity(10);
        write_uvarint(encoded.len() as u64, &mut prefix);
        io.write_all(&prefix).await?;
        io.write_all(&encoded).await?;
        io.flush().await?;
        Ok(())
    }

    #[derive(NetworkBehaviour)]
    struct UncentralIpfsBehaviour {
        identify: identify::Behaviour,
        ping: ping::Behaviour,
        kad: kad::Behaviour<MemoryStore>,
        bitswap: request_response::Behaviour<BitswapCodec>,
    }

    type PendingFetchMap = HashMap<
        request_response::OutboundRequestId,
        (Cid, tokio::sync::oneshot::Sender<Result<Vec<u8>, String>>),
    >;

    enum NodeCmd {
        ProvideCid(Cid),
        Shutdown,
        #[allow(dead_code)]
        DialPeer(PeerId, Multiaddr),
        #[allow(dead_code)]
        RequestBlock {
            peer: PeerId,
            cid: Cid,
            reply: tokio::sync::oneshot::Sender<Result<Vec<u8>, String>>,
        },
    }

    #[derive(Debug)]
    struct SharedIpfsState {
        models: RwLock<HashMap<String, HostedIpfsModel>>,
        listen_addrs: RwLock<Vec<String>>,
        active: AtomicBool,
        paused: AtomicBool,
        stealth: AtomicBool,
        max_upload_bps: AtomicU64,
        uploaded_bytes: AtomicU64,
        connected_peers: AtomicU32,
    }

    /// Live embedded pure-Rust IPFS `libp2p` node (Bitswap 1.2.0 + Amino Kademlia DHT).
    #[derive(Debug)]
    pub struct EmbeddedIpfsNode {
        peer_id: Option<PeerId>,
        state: Arc<SharedIpfsState>,
        cmd_tx: Option<mpsc::UnboundedSender<NodeCmd>>,
    }

    impl EmbeddedIpfsNode {
        /// Starts the embedded pure-Rust IPFS P2P swarm unless `stealth` is active (fail-closed).
        pub fn start(port: u16, stealth: bool) -> Result<Self> {
            let state = Arc::new(SharedIpfsState {
                models: RwLock::new(HashMap::new()),
                listen_addrs: RwLock::new(Vec::new()),
                active: AtomicBool::new(false),
                paused: AtomicBool::new(false),
                stealth: AtomicBool::new(stealth),
                max_upload_bps: AtomicU64::new(0),
                uploaded_bytes: AtomicU64::new(0),
                connected_peers: AtomicU32::new(0),
            });

            if stealth {
                info!("Stealth mode active: embedded IPFS libp2p node disabled fail-closed");
                return Ok(Self {
                    peer_id: None,
                    state,
                    cmd_tx: None,
                });
            }

            let mut swarm = SwarmBuilder::with_new_identity()
                .with_tokio()
                .with_tcp(
                    tcp::Config::default().nodelay(true),
                    noise::Config::new,
                    yamux::Config::default,
                )
                .context("configuring libp2p TCP transport")?
                .with_quic()
                .with_dns()
                .context("configuring libp2p DNS transport")?
                .with_behaviour(|key| {
                    let peer_id = key.public().to_peer_id();
                    let kad_cfg = kad::Config::new(StreamProtocol::new("/ipfs/kad/1.0.0"));
                    let mut kad_beh =
                        kad::Behaviour::with_config(peer_id, MemoryStore::new(peer_id), kad_cfg);
                    kad_beh.set_mode(Some(kad::Mode::Server));

                    let identify_beh = identify::Behaviour::new(identify::Config::new(
                        String::from("/ipfs/id/1.0.0"),
                        key.public(),
                    ));
                    let ping_beh = ping::Behaviour::new(ping::Config::new());
                    let bitswap_beh = request_response::Behaviour::new(
                        [
                            (
                                StreamProtocol::new("/ipfs/bitswap/1.2.0"),
                                ProtocolSupport::Full,
                            ),
                            (
                                StreamProtocol::new("/ipfs/bitswap/1.1.0"),
                                ProtocolSupport::Full,
                            ),
                        ],
                        request_response::Config::default()
                            .with_request_timeout(Duration::from_secs(30)),
                    );

                    Ok(UncentralIpfsBehaviour {
                        identify: identify_beh,
                        ping: ping_beh,
                        kad: kad_beh,
                        bitswap: bitswap_beh,
                    })
                })
                .context("building libp2p IPFS behaviour")?
                .with_swarm_config(|cfg| cfg.with_idle_connection_timeout(Duration::from_secs(60)))
                .build();

            let local_peer_id = *swarm.local_peer_id();

            let tcp_addr: Multiaddr = format!("/ip4/0.0.0.0/tcp/{port}")
                .parse()
                .context("invalid TCP multiaddr")?;
            let quic_addr: Multiaddr = format!("/ip4/0.0.0.0/udp/{port}/quic-v1")
                .parse()
                .context("invalid QUIC multiaddr")?;
            swarm
                .listen_on(tcp_addr)
                .context("binding libp2p IPFS TCP listener")?;
            let _ = swarm.listen_on(quic_addr);

            // Seed Amino Kademlia DHT bootstrap peers
            for (peer_str, addr_str) in AMINO_BOOTSTRAPPERS {
                if let (Ok(pid), Ok(addr)) =
                    (peer_str.parse::<PeerId>(), addr_str.parse::<Multiaddr>())
                {
                    swarm.behaviour_mut().kad.add_address(&pid, addr);
                }
            }
            let _ = swarm.behaviour_mut().kad.bootstrap();

            state.active.store(true, Ordering::Relaxed);
            let (cmd_tx, mut cmd_rx) = mpsc::unbounded_channel::<NodeCmd>();
            let bg_state = Arc::clone(&state);

            tokio::spawn(async move {
                let mut pending_fetches: PendingFetchMap = HashMap::new();

                loop {
                    tokio::select! {
                        Some(cmd) = cmd_rx.recv() => {
                            match cmd {
                                NodeCmd::ProvideCid(cid) => {
                                    let key = kad::RecordKey::new(&cid.to_bytes());
                                    if let Err(err) = swarm.behaviour_mut().kad.start_providing(key) {
                                        debug!(cid = %cid, error = ?err, "DHT start_providing queued");
                                    }
                                }
                                NodeCmd::Shutdown => {
                                    info!("Stealth mode activated: shutting down embedded IPFS libp2p swarm and closing all clearnet listeners");
                                    bg_state.active.store(false, Ordering::Relaxed);
                                    bg_state.connected_peers.store(0, Ordering::Relaxed);
                                    bg_state
                                        .listen_addrs
                                        .write()
                                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                                        .clear();
                                    for (_, (_, tx)) in pending_fetches.drain() {
                                        let _ = tx.send(Err(String::from(
                                            "IPFS node shut down for Stealth mode",
                                        )));
                                    }
                                    break;
                                }
                                NodeCmd::DialPeer(peer, addr) => {
                                    swarm.behaviour_mut().kad.add_address(&peer, addr.clone());
                                    let _ = swarm.dial(addr);
                                }
                                NodeCmd::RequestBlock { peer, cid, reply } => {
                                    let req = BitswapMessage {
                                        wants: vec![BitswapWantEntry {
                                            cid,
                                            cancel: false,
                                            want_have: false,
                                            send_dont_have: true,
                                        }],
                                        blocks: Vec::new(),
                                        presences: Vec::new(),
                                    };
                                    let id = swarm.behaviour_mut().bitswap.send_request(&peer, req);
                                    pending_fetches.insert(id, (cid, reply));
                                }
                            }
                        }
                        event = swarm.select_next_some() => {
                            match event {
                                SwarmEvent::NewListenAddr { address, .. } => {
                                    let full = format!("{address}/p2p/{local_peer_id}");
                                    info!(addr = %full, "embedded IPFS libp2p listening");
                                    let mut guard = bg_state
                                        .listen_addrs
                                        .write()
                                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                                    if !guard.contains(&full) {
                                        guard.push(full);
                                    }
                                }
                                SwarmEvent::ConnectionEstablished { .. } => {
                                    bg_state.connected_peers.fetch_add(1, Ordering::Relaxed);
                                }
                                SwarmEvent::ConnectionClosed { .. } => {
                                    let mut cur = bg_state.connected_peers.load(Ordering::Relaxed);
                                    while cur > 0 {
                                        match bg_state.connected_peers.compare_exchange_weak(
                                            cur,
                                            cur - 1,
                                            Ordering::Relaxed,
                                            Ordering::Relaxed,
                                        ) {
                                            Ok(_) => break,
                                            Err(actual) => cur = actual,
                                        }
                                    }
                                }
                                SwarmEvent::Behaviour(UncentralIpfsBehaviourEvent::Identify(
                                    identify::Event::Received { peer_id, info, .. }
                                )) => {
                                    for addr in info.listen_addrs {
                                        swarm.behaviour_mut().kad.add_address(&peer_id, addr);
                                    }
                                }
                                SwarmEvent::Behaviour(UncentralIpfsBehaviourEvent::Bitswap(
                                    request_response::Event::Message { message, .. }
                                )) => {
                                    match message {
                                        request_response::Message::Request {
                                            request,
                                            channel,
                                            ..
                                        } => {
                                            let resp = serve_bitswap_request(&bg_state, &request).await;
                                            let _ = swarm
                                                .behaviour_mut()
                                                .bitswap
                                                .send_response(channel, resp);
                                        }
                                        request_response::Message::Response {
                                            request_id,
                                            response,
                                        } => {
                                            if let Some((expected_cid, tx)) =
                                                pending_fetches.remove(&request_id)
                                            {
                                                if let Some((_, data)) = response
                                                    .blocks
                                                    .into_iter()
                                                    .find(|(c, _)| *c == expected_cid)
                                                {
                                                    if expected_cid.verify_bytes(&data) {
                                                        let _ = tx.send(Ok(data));
                                                    } else {
                                                        let _ = tx.send(Err(String::from(
                                                            "peer returned block failing SHA-256 CID check",
                                                        )));
                                                    }
                                                } else {
                                                    let _ = tx.send(Err(String::from(
                                                        "peer did not return requested block",
                                                    )));
                                                }
                                            }
                                        }
                                    }
                                }
                                SwarmEvent::Behaviour(UncentralIpfsBehaviourEvent::Bitswap(
                                    request_response::Event::OutboundFailure {
                                        request_id,
                                        error,
                                        ..
                                    }
                                )) => {
                                    if let Some((_, tx)) = pending_fetches.remove(&request_id) {
                                        let _ = tx.send(Err(format!("bitswap request failed: {error:?}")));
                                    }
                                }
                                _ => {}
                            }
                        }
                    }
                }
            });

            Ok(Self {
                peer_id: Some(local_peer_id),
                state,
                cmd_tx: Some(cmd_tx),
            })
        }

        pub fn set_network_mode(&self, mode: &NetworkMode) {
            let stealth = mode.is_stealth();
            self.state.stealth.store(stealth, Ordering::Relaxed);
            if stealth {
                self.state.paused.store(true, Ordering::Relaxed);
                self.state.active.store(false, Ordering::Relaxed);
                self.state.connected_peers.store(0, Ordering::Relaxed);
                self.state
                    .listen_addrs
                    .write()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .clear();
                if let Some(ref tx) = self.cmd_tx {
                    let _ = tx.send(NodeCmd::Shutdown);
                }
            }
        }

        pub fn apply_budget(&self, paused: bool, max_upload_bps: u64) {
            let effective_pause = paused || self.state.stealth.load(Ordering::Relaxed);
            self.state.paused.store(effective_pause, Ordering::Relaxed);
            self.state
                .max_upload_bps
                .store(max_upload_bps, Ordering::Relaxed);
        }

        pub fn add_seed(
            &self,
            model_id: String,
            root_cid: &str,
            index_path: &Path,
            file_paths: Vec<(String, PathBuf)>,
        ) -> Result<()> {
            let index = Arc::new(
                UnixFsIndex::load_from_file(index_path)
                    .with_context(|| format!("loading .uipfs index {}", index_path.display()))?,
            );
            let parsed_root: Cid = root_cid.parse()?;
            {
                let mut guard = self
                    .state
                    .models
                    .write()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                guard.insert(
                    model_id.clone(),
                    HostedIpfsModel {
                        model_id,
                        index,
                        file_paths: Arc::new(file_paths),
                    },
                );
            }
            if let Some(ref tx) = self.cmd_tx {
                let _ = tx.send(NodeCmd::ProvideCid(parsed_root));
            }
            Ok(())
        }

        pub fn remove_seed(&self, model_id: &str) {
            let mut guard = self
                .state
                .models
                .write()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard.remove(model_id);
        }

        pub fn metrics(&self) -> IpfsP2pMetrics {
            let listen_addrs = self
                .state
                .listen_addrs
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .clone();
            let hosted_cids = self
                .state
                .models
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .values()
                .map(|m| (m.model_id.clone(), m.index.root_cid.to_string_v1()))
                .collect();
            IpfsP2pMetrics {
                active: self.state.active.load(Ordering::Relaxed)
                    && !self.state.stealth.load(Ordering::Relaxed),
                peer_id: self.peer_id.map(|p| p.to_string()),
                listen_addrs,
                uploaded_bytes: self.state.uploaded_bytes.load(Ordering::Relaxed),
                connected_peers: self.state.connected_peers.load(Ordering::Relaxed),
                hosted_cids,
            }
        }

        #[cfg(test)]
        pub fn peer_id(&self) -> Option<PeerId> {
            self.peer_id
        }

        #[cfg(test)]
        pub async fn fetch_block_from_peer(
            &self,
            peer: PeerId,
            addr: Multiaddr,
            cid: Cid,
        ) -> Result<Vec<u8>> {
            let tx = self
                .cmd_tx
                .as_ref()
                .ok_or_else(|| anyhow::anyhow!("IPFS node not active"))?;
            let _ = tx.send(NodeCmd::DialPeer(peer, addr));
            tokio::time::sleep(Duration::from_millis(200)).await;
            let (reply_tx, reply_rx) = tokio::sync::oneshot::channel();
            let _ = tx.send(NodeCmd::RequestBlock {
                peer,
                cid,
                reply: reply_tx,
            });
            let res = tokio::time::timeout(Duration::from_secs(5), reply_rx)
                .await
                .context("bitswap fetch timed out")??;
            res.map_err(|e| anyhow::anyhow!(e))
        }
    }

    async fn serve_bitswap_request(
        state: &Arc<SharedIpfsState>,
        req: &BitswapMessage,
    ) -> BitswapMessage {
        if state.paused.load(Ordering::Relaxed) || state.stealth.load(Ordering::Relaxed) {
            return BitswapMessage::default();
        }
        let mut resp = BitswapMessage::default();
        let mut bytes_sent = 0u64;

        for want in req.wants.iter().take(MAX_WANTS_PER_REQUEST) {
            if want.cancel {
                continue;
            }
            let cid = want.cid;
            let candidates: Vec<HostedIpfsModel> = {
                let guard = state
                    .models
                    .read()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                guard
                    .values()
                    .filter(|m| m.index.has_block(&cid))
                    .cloned()
                    .collect()
            };

            if want.want_have {
                if !candidates.is_empty() {
                    resp.presences.push((cid, true));
                } else if want.send_dont_have {
                    resp.presences.push((cid, false));
                }
                continue;
            }

            if bytes_sent as usize >= MAX_RESPONSE_BYTES {
                break;
            }

            let mut found = None;
            for model in candidates {
                let block = tokio::task::spawn_blocking(move || {
                    model.index.read_block(&cid, &model.file_paths)
                })
                .await
                .ok()
                .and_then(Result::ok)
                .flatten();
                if let Some(data) = block {
                    found = Some(data);
                    break;
                }
            }

            if let Some(data) = found {
                if bytes_sent.saturating_add(data.len() as u64) > MAX_RESPONSE_BYTES as u64
                    && !resp.blocks.is_empty()
                {
                    break;
                }
                bytes_sent = bytes_sent.saturating_add(data.len() as u64);
                resp.blocks.push((cid, data));
            } else if want.send_dont_have {
                resp.presences.push((cid, false));
            }
        }

        if bytes_sent > 0 {
            state
                .uploaded_bytes
                .fetch_add(bytes_sent, Ordering::Relaxed);
            let cap = state.max_upload_bps.load(Ordering::Relaxed);
            if cap > 0 {
                let delay = Duration::from_secs_f64((bytes_sent as f64 / cap as f64).min(1.0));
                tokio::time::sleep(delay).await;
            }
        }
        resp
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use uncentral_ipfs::build_unixfs_index;

        #[tokio::test]
        async fn two_embedded_libp2p_nodes_exchange_zero_copy_verified_blocks() {
            let tmp = tempfile::tempdir().unwrap();
            let f = tmp.path().join("weights.bin");
            let payload = b"self-contained pure-rust libp2p bitswap verified weights!";
            std::fs::write(&f, payload).unwrap();

            let paths = vec![(String::from("weights.bin"), f)];
            let index = build_unixfs_index(&paths, 262_144).unwrap();
            let file_cid = index.files[0].cid;
            let idx_path = tmp.path().join("model.uipfs");
            index.save_to_file(&idx_path).unwrap();

            let provider = EmbeddedIpfsNode::start(0, false).unwrap();
            provider
                .add_seed(
                    String::from("test:model"),
                    &index.root_cid.to_string_v1(),
                    &idx_path,
                    paths,
                )
                .unwrap();

            // Wait briefly for loopback listen address to bind
            tokio::time::sleep(Duration::from_millis(200)).await;
            let prov_metrics = provider.metrics();
            assert!(prov_metrics.active);
            let prov_peer = provider.peer_id().unwrap();
            let tcp_addr: Multiaddr = prov_metrics
                .listen_addrs
                .iter()
                .find(|a| a.contains("/tcp/") && a.contains("/ip4/127.0.0.1/"))
                .expect("loopback TCP listen addr")
                .parse()
                .unwrap();

            let client = EmbeddedIpfsNode::start(0, false).unwrap();
            let fetched = client
                .fetch_block_from_peer(prov_peer, tcp_addr.clone(), file_cid)
                .await
                .expect("bitswap peer block fetch should succeed");
            assert_eq!(fetched, payload);
            assert!(provider.metrics().uploaded_bytes >= payload.len() as u64);

            // Stealth mode fails closed with zero active P2P listeners
            let stealth = EmbeddedIpfsNode::start(0, true).unwrap();
            assert!(!stealth.metrics().active);
            assert_eq!(stealth.metrics().listen_addrs.len(), 0);

            // Live transition from Everyday -> Stealth shuts down active listeners & blocks fetches
            provider.set_network_mode(&NetworkMode::Stealth(
                uncentral_core::StealthConfig::default(),
            ));
            tokio::time::sleep(Duration::from_millis(150)).await;
            let after_stealth = provider.metrics();
            assert!(!after_stealth.active);
            assert_eq!(after_stealth.listen_addrs.len(), 0);
            assert_eq!(after_stealth.connected_peers, 0);
            assert!(
                client
                    .fetch_block_from_peer(prov_peer, tcp_addr, file_cid)
                    .await
                    .is_err(),
                "peer must not serve blocks after live Stealth shutdown"
            );
        }
    }
}

pub use imp::EmbeddedIpfsNode;
