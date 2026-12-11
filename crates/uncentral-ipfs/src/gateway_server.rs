//! Self-contained zero-copy HTTP Trustless IPFS Gateway (`IPIP-402`).
//!
//! Serves `GET /ipfs/<cid>?format=raw`, `GET /ipfs/<cid>?format=car`, and direct file downloads
//! `GET /ipfs/<cid>/<relpath>` (with HTTP `Range` support) directly from read-only local model
//! files via the [`UnixFsIndex`] with zero disk duplication and adaptive bandwidth throttling.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncSeekExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Semaphore;
use tracing::{debug, info, warn};

const MAX_CONCURRENT_CONNS: usize = 64;
const MAX_HTTP_LINE_BYTES: usize = 8 * 1024;
const MAX_HTTP_HEADERS: usize = 64;
const HEADER_READ_TIMEOUT: Duration = Duration::from_secs(15);

use crate::IpfsError;
use crate::car::{encode_car_v1_header, write_car_v1_block};
use crate::cid::{CODEC_DAG_PB, CODEC_RAW, Cid};
use crate::index::UnixFsIndex;

/// One local model registered for zero-copy serving on the embedded IPFS Trustless Gateway.
#[derive(Debug, Clone)]
pub struct HostedIpfsModel {
    pub model_id: String,
    pub index: Arc<UnixFsIndex>,
    pub file_paths: Arc<Vec<(String, PathBuf)>>,
}

/// Thread-safe registry + live bandwidth controller for the embedded IPFS Trustless Gateway.
#[derive(Debug, Default)]
pub struct IpfsGatewayState {
    models: RwLock<HashMap<String, HostedIpfsModel>>,
    paused: AtomicBool,
    max_upload_bps: AtomicU64,
    uploaded_bytes: AtomicU64,
}

impl IpfsGatewayState {
    /// Creates a new shared gateway state.
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    /// Registers or replaces a model's zero-copy UnixFS index.
    pub fn register_model(&self, hosted: HostedIpfsModel) {
        let mut guard = self
            .models
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.insert(hosted.model_id.clone(), hosted);
    }

    /// Removes a model from active gateway hosting.
    pub fn unregister_model(&self, model_id: &str) {
        let mut guard = self
            .models
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.remove(model_id);
    }

    /// Clears all hosted models (used during Panic stop).
    pub fn clear_all(&self) {
        let mut guard = self
            .models
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.clear();
    }

    /// Updates adaptive pause & upload bandwidth limit (`0` = unlimited when unpaused).
    pub fn apply_budget(&self, paused: bool, max_upload_bps: u64) {
        self.paused.store(paused, Ordering::Relaxed);
        self.max_upload_bps.store(max_upload_bps, Ordering::Relaxed);
    }

    /// Returns total verified bytes served over HTTP gateway since boot.
    pub fn uploaded_bytes(&self) -> u64 {
        self.uploaded_bytes.load(Ordering::Relaxed)
    }

    /// Returns all currently hosted `(model_id, root_cid)` pairs.
    pub fn hosted_cids(&self) -> Vec<(String, String)> {
        let guard = self
            .models
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard
            .values()
            .map(|m| (m.model_id.clone(), m.index.root_cid.to_string_v1()))
            .collect()
    }

    /// Resolves a single block by [`Cid`] across all hosted models zero-copy.
    pub fn read_block(&self, cid: &Cid) -> Result<Option<Vec<u8>>, IpfsError> {
        let snapshot: Vec<HostedIpfsModel> = {
            let guard = self
                .models
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard
                .values()
                .filter(|m| m.index.has_block(cid))
                .cloned()
                .collect()
        };
        for model in snapshot {
            if let Some(bytes) = model.index.read_block(cid, &model.file_paths)? {
                return Ok(Some(bytes));
            }
        }
        Ok(None)
    }

    /// Finds a hosted model whose root CID matches `cid`.
    pub fn find_by_root_cid(&self, cid: &Cid) -> Option<HostedIpfsModel> {
        let guard = self
            .models
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.values().find(|m| m.index.root_cid == *cid).cloned()
    }
}

/// Self-contained zero-copy HTTP Trustless IPFS Gateway server.
#[derive(Debug)]
pub struct IpfsGatewayServer {
    listener: TcpListener,
    local_addr: SocketAddr,
    state: Arc<IpfsGatewayState>,
}

impl IpfsGatewayServer {
    /// Binds the embedded HTTP Trustless Gateway on `bind_addr` (e.g. `127.0.0.1:8089` or `0.0.0.0:8089`).
    pub async fn bind(bind_addr: &str, state: Arc<IpfsGatewayState>) -> Result<Self, IpfsError> {
        let listener = TcpListener::bind(bind_addr).await?;
        let local_addr = listener.local_addr()?;
        info!(addr = %local_addr, "self-contained IPFS Trustless Gateway listening");
        Ok(Self {
            listener,
            local_addr,
            state,
        })
    }

    /// Returns the actual bound socket address.
    pub const fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// Returns a handle to the shared gateway registry/metrics state.
    pub fn state(&self) -> Arc<IpfsGatewayState> {
        Arc::clone(&self.state)
    }

    /// Serves incoming Trustless Gateway requests until the task is cancelled.
    pub async fn serve(self) -> Result<(), IpfsError> {
        let is_loopback = self.local_addr.ip().is_loopback();
        let conn_sem = Arc::new(Semaphore::new(MAX_CONCURRENT_CONNS));
        loop {
            let (mut stream, peer) = self.listener.accept().await?;
            let Ok(permit) = Arc::clone(&conn_sem).try_acquire_owned() else {
                let _ = write_simple_response(
                    &mut stream,
                    "503 Service Unavailable",
                    "text/plain",
                    b"IPFS gateway connection limit reached\n",
                )
                .await;
                continue;
            };
            let state = Arc::clone(&self.state);
            tokio::spawn(async move {
                let _permit = permit;
                if let Err(err) = handle_connection(stream, state, is_loopback).await {
                    debug!(%peer, error = %err, "IPFS gateway connection closed");
                }
            });
        }
    }
}

async fn read_bounded_line(
    reader: &mut BufReader<TcpStream>,
    max_bytes: usize,
) -> Result<Option<String>, IpfsError> {
    let mut buf = Vec::with_capacity(256);
    let n = reader
        .take((max_bytes + 1) as u64)
        .read_until(b'\n', &mut buf)
        .await?;
    if n == 0 {
        return Ok(None);
    }
    if buf.len() > max_bytes {
        return Err(IpfsError::Gateway(String::from(
            "HTTP header line exceeded maximum length",
        )));
    }
    Ok(Some(String::from_utf8_lossy(&buf).into_owned()))
}

async fn handle_connection(
    stream: TcpStream,
    state: Arc<IpfsGatewayState>,
    is_loopback: bool,
) -> Result<(), IpfsError> {
    let mut reader = BufReader::new(stream);
    let parsed_head = tokio::time::timeout(HEADER_READ_TIMEOUT, async {
        let Some(req_line) = read_bounded_line(&mut reader, MAX_HTTP_LINE_BYTES).await? else {
            return Ok(None);
        };
        let mut accept_header = String::new();
        let mut range_header = None::<String>;
        for header_idx in 0..=MAX_HTTP_HEADERS {
            let Some(line) = read_bounded_line(&mut reader, MAX_HTTP_LINE_BYTES).await? else {
                break;
            };
            if line == "\r\n" || line == "\n" {
                break;
            }
            if header_idx == MAX_HTTP_HEADERS {
                return Err(IpfsError::Gateway(String::from(
                    "HTTP request exceeded maximum header count",
                )));
            }
            if let Some((k, v)) = line.split_once(':') {
                let key = k.trim().to_ascii_lowercase();
                let val = v.trim();
                if key == "accept" {
                    accept_header = val.to_ascii_lowercase();
                } else if key == "range" {
                    range_header = Some(val.to_owned());
                }
            }
        }
        Ok(Some((req_line, accept_header, range_header)))
    })
    .await
    .map_err(|_| IpfsError::Gateway(String::from("request header read timeout")))??;

    let Some((req_line, accept_header, range_header)) = parsed_head else {
        return Ok(());
    };

    let mut parts = req_line.split_whitespace();
    let method = parts.next().unwrap_or("");
    let target = parts.next().unwrap_or("/");

    let mut stream = reader.into_inner();
    if method != "GET" && method != "HEAD" {
        write_simple_response(
            &mut stream,
            "405 Method Not Allowed",
            "text/plain",
            b"Method Not Allowed\n",
        )
        .await?;
        return Ok(());
    }
    let is_head = method == "HEAD";

    let (path, query) = target.split_once('?').unwrap_or((target, ""));
    if path == "/health" || path == "/" {
        let hosted = state.hosted_cids();
        let body = if is_loopback {
            serde_json::to_vec(&serde_json::json!({
                "ok": true,
                "server": "uncentral-ipfs-gateway",
                "hosted_count": hosted.len(),
                "uploaded_bytes": state.uploaded_bytes(),
                "cids": hosted.into_iter().map(|(id, cid)| serde_json::json!({"model_id": id, "cid": cid})).collect::<Vec<_>>(),
            }))
            .unwrap_or_default()
        } else {
            // Do not enumerate hosted model IDs or CIDs to arbitrary remote scanners on non-loopback binds.
            serde_json::to_vec(&serde_json::json!({
                "ok": true,
                "server": "uncentral-ipfs-gateway",
                "hosted_count": hosted.len(),
            }))
            .unwrap_or_default()
        };
        write_simple_response(&mut stream, "200 OK", "application/json", &body).await?;
        return Ok(());
    }

    if state.paused.load(Ordering::Relaxed) {
        write_simple_response(
            &mut stream,
            "503 Service Unavailable",
            "text/plain",
            b"Uncentral IPFS gateway is paused by adaptive controller\n",
        )
        .await?;
        return Ok(());
    }

    let Some(rest) = path.strip_prefix("/ipfs/") else {
        write_simple_response(&mut stream, "404 Not Found", "text/plain", b"Not Found\n").await?;
        return Ok(());
    };

    let (cid_part, sub_path) = match rest.split_once('/') {
        Some((c, p)) if !p.is_empty() => (c, Some(p)),
        Some((c, _)) => (c, None),
        None => (rest, None),
    };

    let Ok(cid) = cid_part.parse::<Cid>() else {
        write_simple_response(
            &mut stream,
            "400 Bad Request",
            "text/plain",
            b"Invalid CID\n",
        )
        .await?;
        return Ok(());
    };

    let format = parse_query_param(query, "format");
    let wants_raw = format.as_deref() == Some("raw")
        || (format.is_none() && accept_header.contains("application/vnd.ipld.raw"));
    let wants_car = format.as_deref() == Some("car")
        || (format.is_none() && accept_header.contains("application/vnd.ipld.car"));

    if wants_raw && sub_path.is_none() {
        let state_clone = Arc::clone(&state);
        let block = tokio::task::spawn_blocking(move || state_clone.read_block(&cid))
            .await
            .map_err(|e| IpfsError::Gateway(e.to_string()))??;
        let Some(bytes) = block else {
            write_simple_response(
                &mut stream,
                "404 Not Found",
                "text/plain",
                b"Block not found\n",
            )
            .await?;
            return Ok(());
        };
        let header = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/vnd.ipld.raw\r\nContent-Length: {}\r\nCache-Control: public, max-age=29030400, immutable\r\nX-Content-Type-Options: nosniff\r\nConnection: close\r\n\r\n",
            bytes.len()
        );
        stream.write_all(header.as_bytes()).await?;
        if !is_head {
            write_throttled(&mut stream, &bytes, &state).await?;
        }
        stream.flush().await?;
        return Ok(());
    }

    if wants_car && sub_path.is_none() {
        let Some(hosted) = state.find_by_root_cid(&cid) else {
            // Single-block CAR fallback if requested CID is an individual file/leaf/node
            let state_clone = Arc::clone(&state);
            let block = tokio::task::spawn_blocking(move || state_clone.read_block(&cid))
                .await
                .map_err(|e| IpfsError::Gateway(e.to_string()))??;
            let Some(bytes) = block else {
                write_simple_response(
                    &mut stream,
                    "404 Not Found",
                    "text/plain",
                    b"CID not found\n",
                )
                .await?;
                return Ok(());
            };
            let mut car = encode_car_v1_header(&[cid])?;
            write_car_v1_block(&mut car, &cid, &bytes)?;
            let header = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/vnd.ipld.car; version=1\r\nContent-Length: {}\r\nX-Content-Type-Options: nosniff\r\nConnection: close\r\n\r\n",
                car.len()
            );
            stream.write_all(header.as_bytes()).await?;
            if !is_head {
                write_throttled(&mut stream, &car, &state).await?;
            }
            stream.flush().await?;
            return Ok(());
        };

        // Stream full model CARv1 zero-copy using HTTP chunked transfer encoding
        let header = "HTTP/1.1 200 OK\r\nContent-Type: application/vnd.ipld.car; version=1\r\nTransfer-Encoding: chunked\r\nX-Content-Type-Options: nosniff\r\nConnection: close\r\n\r\n";
        stream.write_all(header.as_bytes()).await?;
        if !is_head {
            let car_hdr = encode_car_v1_header(&[cid])?;
            write_http_chunk(&mut stream, &car_hdr, &state).await?;

            // Emit DAG-PB internal nodes
            for (digest, node_bytes) in &hosted.index.dag_nodes {
                let node_cid = Cid::from_digest(CODEC_DAG_PB, *digest);
                let mut sec = Vec::with_capacity(node_bytes.len() + 48);
                write_car_v1_block(&mut sec, &node_cid, node_bytes)?;
                write_http_chunk(&mut stream, &sec, &state).await?;
            }

            // Stream raw leaves directly from read-only local files
            for leaf in &hosted.index.leaves {
                let leaf_cid = Cid::from_digest(CODEC_RAW, leaf.digest);
                let hosted_clone = hosted.clone();
                let leaf_bytes = tokio::task::spawn_blocking(move || {
                    hosted_clone
                        .index
                        .read_block(&leaf_cid, &hosted_clone.file_paths)
                })
                .await
                .map_err(|e| IpfsError::Gateway(e.to_string()))??;
                if let Some(bytes) = leaf_bytes {
                    let mut sec = Vec::with_capacity(bytes.len() + 48);
                    write_car_v1_block(&mut sec, &leaf_cid, &bytes)?;
                    write_http_chunk(&mut stream, &sec, &state).await?;
                }
            }
            stream.write_all(b"0\r\n\r\n").await?;
        }
        stream.flush().await?;
        return Ok(());
    }

    // Direct file path download with Range support: `GET /ipfs/<root_cid>/<relpath>`
    if let Some(rel) = sub_path {
        let Some(hosted) = state.find_by_root_cid(&cid) else {
            write_simple_response(
                &mut stream,
                "404 Not Found",
                "text/plain",
                b"Root CID not found\n",
            )
            .await?;
            return Ok(());
        };
        let decoded_rel = percent_decode(rel);
        let Some((file_idx, entry)) = hosted.index.find_file_index(&decoded_rel) else {
            write_simple_response(
                &mut stream,
                "404 Not Found",
                "text/plain",
                b"File not found\n",
            )
            .await?;
            return Ok(());
        };
        let Some((_, disk_path)) = hosted.file_paths.get(file_idx) else {
            write_simple_response(
                &mut stream,
                "404 Not Found",
                "text/plain",
                b"File path missing\n",
            )
            .await?;
            return Ok(());
        };

        let total = entry.size_bytes;
        let (start, end, is_partial) = parse_byte_range(range_header.as_deref(), total);
        let len = end.saturating_sub(start).saturating_add(1);
        let status = if is_partial {
            "206 Partial Content"
        } else {
            "200 OK"
        };
        let extra = if is_partial {
            format!("Content-Range: bytes {start}-{end}/{total}\r\n")
        } else {
            String::new()
        };
        let hdr = format!(
            "HTTP/1.1 {status}\r\nContent-Type: application/octet-stream\r\nAccept-Ranges: bytes\r\n{extra}Content-Length: {len}\r\nX-Content-Type-Options: nosniff\r\nConnection: close\r\n\r\n"
        );
        stream.write_all(hdr.as_bytes()).await?;
        if !is_head && total > 0 {
            let mut f = tokio::fs::File::open(disk_path).await?;
            f.seek(std::io::SeekFrom::Start(start)).await?;
            let mut remaining = len;
            let mut buf = vec![0u8; 64 * 1024];
            while remaining > 0 {
                let to_read = (remaining as usize).min(buf.len());
                let n = f.read(&mut buf[..to_read]).await?;
                if n == 0 {
                    break;
                }
                write_throttled(&mut stream, &buf[..n], &state).await?;
                remaining = remaining.saturating_sub(n as u64);
            }
        }
        stream.flush().await?;
        return Ok(());
    }

    // Bare `/ipfs/<root_cid>`: return clean JSON directory listing of the hosted asset
    if let Some(hosted) = state.find_by_root_cid(&cid) {
        let body = serde_json::to_vec_pretty(&serde_json::json!({
            "cid": cid.to_string_v1(),
            "model_id": hosted.model_id,
            "total_bytes": hosted.index.total_bytes,
            "chunk_size": hosted.index.chunk_size,
            "files": hosted.index.files,
            "raw_block_url": format!("/ipfs/{}?format=raw", cid.to_string_v1()),
            "car_url": format!("/ipfs/{}?format=car", cid.to_string_v1()),
        }))
        .unwrap_or_default();
        write_simple_response(&mut stream, "200 OK", "application/json", &body).await?;
    } else {
        write_simple_response(
            &mut stream,
            "404 Not Found",
            "text/plain",
            b"CID not hosted\n",
        )
        .await?;
    }
    Ok(())
}

async fn write_simple_response(
    stream: &mut TcpStream,
    status: &str,
    content_type: &str,
    body: &[u8],
) -> Result<(), IpfsError> {
    let hdr = format!(
        "HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    stream.write_all(hdr.as_bytes()).await?;
    stream.write_all(body).await?;
    stream.flush().await?;
    Ok(())
}

async fn write_http_chunk(
    stream: &mut TcpStream,
    data: &[u8],
    state: &IpfsGatewayState,
) -> Result<(), IpfsError> {
    if data.is_empty() {
        return Ok(());
    }
    let size_line = format!("{:x}\r\n", data.len());
    stream.write_all(size_line.as_bytes()).await?;
    write_throttled(stream, data, state).await?;
    stream.write_all(b"\r\n").await?;
    Ok(())
}

async fn write_throttled(
    stream: &mut TcpStream,
    data: &[u8],
    state: &IpfsGatewayState,
) -> Result<(), IpfsError> {
    let start = Instant::now();
    stream.write_all(data).await?;
    let n = data.len() as u64;
    state.uploaded_bytes.fetch_add(n, Ordering::Relaxed);
    let cap = state.max_upload_bps.load(Ordering::Relaxed);
    if cap > 0 && n > 0 {
        let expected_secs = n as f64 / cap as f64;
        let expected = Duration::from_secs_f64(expected_secs.min(2.0));
        if let Some(sleep_for) = expected.checked_sub(start.elapsed()) {
            tokio::time::sleep(sleep_for).await;
        }
    }
    Ok(())
}

fn parse_query_param(query: &str, key: &str) -> Option<String> {
    for pair in query.split('&') {
        if let Some((k, v)) = pair.split_once('=')
            && k == key
        {
            return Some(v.to_owned());
        }
    }
    None
}

fn parse_byte_range(range: Option<&str>, total: u64) -> (u64, u64, bool) {
    if total == 0 {
        return (0, 0, false);
    }
    let Some(r) = range.and_then(|s| s.strip_prefix("bytes=")) else {
        return (0, total - 1, false);
    };
    let first = r.split(',').next().unwrap_or("");
    let Some((s_str, e_str)) = first.split_once('-') else {
        return (0, total - 1, false);
    };
    if s_str.is_empty() {
        if let Ok(suffix) = e_str.parse::<u64>() {
            let start = total.saturating_sub(suffix);
            return (start, total - 1, true);
        }
        return (0, total - 1, false);
    }
    let Ok(start) = s_str.parse::<u64>() else {
        return (0, total - 1, false);
    };
    let end = if e_str.is_empty() {
        total - 1
    } else {
        e_str.parse::<u64>().unwrap_or(total - 1).min(total - 1)
    };
    if start > end || start >= total {
        warn!(start, end, total, "clamping out-of-bounds byte range");
        return (0, total - 1, false);
    }
    (start, end, true)
}

fn percent_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let Ok(hex_str) = std::str::from_utf8(&bytes[i + 1..i + 3])
            && let Ok(val) = u8::from_str_radix(hex_str, 16)
        {
            out.push(val);
            i += 3;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}
