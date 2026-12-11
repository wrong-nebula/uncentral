//! Zero-code-change local Hugging Face Hub mirror server (`HF_ENDPOINT=http://127.0.0.1:7869`).
//!
//! When `HF_ENDPOINT` points at this loopback-only HTTP/1.1 server, standard Python/Rust tools
//! (`huggingface_hub`, `transformers`, `vllm`, `mlx-lm`, `datasets`) transparently resolve models
//! and verified pure-data datasets from local caches and Uncentral P2P swarms — continuing to work
//! even if `huggingface.co` is down, blocked, or rate-limited.
//!
//! Security invariants:
//! - Binds strictly to `127.0.0.1` (never exposed to LAN/WAN).
//! - Rejects path traversal, backslashes, NUL bytes, and malformed repository identifiers.
//! - Honors `AppConfig::network_mode` fail-closed during any upstream or P2P resolution.

use std::fmt::Write as _;
use std::io::SeekFrom;
use std::net::SocketAddr;
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;

use anyhow::{Context, Result};
use serde_json::json;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncSeekExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tracing::{debug, info};
use uncentral_core::DetectedModel;
use uncentral_crypto::MasterKey;
use uncentral_platform::AppPaths;
use uncentral_scanner::{ScanRoots, scan_all_async};
use uncentral_storage::EncryptedStore;

use crate::planner::{ModelEnsureSpec, ensure_model_for_mirror};

const MAX_HEADER_BYTES: usize = 32 * 1024;

/// Configuration for the local `HF_ENDPOINT` loopback mirror.
#[derive(Debug, Clone)]
pub struct MirrorConfig {
    pub port: u16,
    /// When `true`, strictly serves local caches + P2P swarms without falling back to `huggingface.co`.
    pub offline_p2p_only: bool,
    /// Optional override scan roots (used in deterministic tests).
    pub extra_scan_dirs: Vec<PathBuf>,
}

impl Default for MirrorConfig {
    fn default() -> Self {
        Self {
            port: 7869,
            offline_p2p_only: false,
            extra_scan_dirs: Vec::new(),
        }
    }
}

/// Running handle for a bound `127.0.0.1` Hugging Face Hub mirror listener.
#[derive(Debug)]
pub struct LocalHfMirror {
    listener: TcpListener,
    addr: SocketAddr,
    config: MirrorConfig,
    paths: AppPaths,
    master_key: MasterKey,
}

impl LocalHfMirror {
    /// Binds strictly on `127.0.0.1:<port>` (use port `0` for OS-assigned ephemeral port).
    pub async fn bind(
        config: MirrorConfig,
        paths: AppPaths,
        master_key: MasterKey,
    ) -> Result<Self> {
        let listener = TcpListener::bind(("127.0.0.1", config.port))
            .await
            .with_context(|| format!("binding HF_ENDPOINT mirror on 127.0.0.1:{}", config.port))?;
        let addr = listener.local_addr()?;
        info!(%addr, offline_p2p_only = config.offline_p2p_only, "Uncentral HF_ENDPOINT mirror listening");
        Ok(Self {
            listener,
            addr,
            config,
            paths,
            master_key,
        })
    }

    /// Returns the actual bound loopback address (`127.0.0.1:<port>`).
    pub const fn local_addr(&self) -> SocketAddr {
        self.addr
    }

    /// Runs the HTTP accept loop until the process is interrupted.
    pub async fn serve(self) -> Result<()> {
        let shared = Arc::new(MirrorContext {
            config: self.config,
            paths: self.paths,
            master_key: self.master_key,
        });
        loop {
            let (stream, _peer) = self.listener.accept().await?;
            let ctx = Arc::clone(&shared);
            tokio::spawn(async move {
                if let Err(err) = handle_http_connection(stream, ctx).await {
                    debug!(error = %err, "HF_ENDPOINT mirror request ended");
                }
            });
        }
    }
}

struct MirrorContext {
    config: MirrorConfig,
    paths: AppPaths,
    master_key: MasterKey,
}

impl MirrorContext {
    fn open_store(&self) -> Option<EncryptedStore> {
        let dek = self.master_key.derive_db_key().ok()?;
        let wrap = self.master_key.derive_identity_wrap_key().ok()?;
        EncryptedStore::open(&self.paths.db_path, dek, wrap).ok()
    }
}

#[derive(Debug, PartialEq, Eq)]
enum MirrorRoute {
    Health,
    ApiRepo {
        is_dataset: bool,
        repo_id: String,
        rev: String,
    },
    ApiTree {
        is_dataset: bool,
        repo_id: String,
        rev: String,
    },
    ResolveFile {
        is_dataset: bool,
        repo_id: String,
        rev: String,
        rel_path: String,
    },
}

fn parse_mirror_route(raw_target: &str) -> Option<MirrorRoute> {
    let path_only = raw_target.split('?').next().unwrap_or(raw_target);
    let trimmed = path_only.trim_start_matches('/');
    if trimmed.is_empty() || trimmed == "health" || trimmed == "api/whoami-v2" {
        return Some(MirrorRoute::Health);
    }

    let segs: Vec<&str> = trimmed.split('/').filter(|s| !s.is_empty()).collect();

    // /api/models/{org}/{repo}[/revision/{rev} | /tree/{rev}]
    // /api/datasets/{org}/{repo}[/revision/{rev} | /tree/{rev}]
    if segs.len() >= 4 && segs[0] == "api" && (segs[1] == "models" || segs[1] == "datasets") {
        let is_dataset = segs[1] == "datasets";
        let repo_id = format!("{}/{}", segs[2], segs[3]);
        if !is_safe_repo_id(&repo_id) {
            return None;
        }
        if segs.len() == 4 {
            return Some(MirrorRoute::ApiRepo {
                is_dataset,
                repo_id,
                rev: String::from("main"),
            });
        }
        if segs.len() >= 6 && segs[4] == "revision" && is_safe_rev(segs[5]) {
            return Some(MirrorRoute::ApiRepo {
                is_dataset,
                repo_id,
                rev: segs[5].to_owned(),
            });
        }
        if segs.len() >= 6 && segs[4] == "tree" && is_safe_rev(segs[5]) {
            return Some(MirrorRoute::ApiTree {
                is_dataset,
                repo_id,
                rev: segs[5].to_owned(),
            });
        }
        return None;
    }

    // /datasets/{org}/{repo}/resolve/{rev}/{rel_path...}
    if segs.len() >= 6 && segs[0] == "datasets" && segs[3] == "resolve" {
        let repo_id = format!("{}/{}", segs[1], segs[2]);
        let rev = segs[4];
        let rel = percent_decode(&segs[5..].join("/"));
        if is_safe_repo_id(&repo_id) && is_safe_rev(rev) && is_safe_rel_path(&rel) {
            return Some(MirrorRoute::ResolveFile {
                is_dataset: true,
                repo_id,
                rev: rev.to_owned(),
                rel_path: rel,
            });
        }
        return None;
    }

    // /{org}/{repo}/resolve/{rev}/{rel_path...}
    if segs.len() >= 5 && segs[2] == "resolve" {
        let repo_id = format!("{}/{}", segs[0], segs[1]);
        let rev = segs[3];
        let rel = percent_decode(&segs[4..].join("/"));
        if is_safe_repo_id(&repo_id) && is_safe_rev(rev) && is_safe_rel_path(&rel) {
            return Some(MirrorRoute::ResolveFile {
                is_dataset: false,
                repo_id,
                rev: rev.to_owned(),
                rel_path: rel,
            });
        }
        return None;
    }

    None
}

async fn handle_http_connection(stream: TcpStream, ctx: Arc<MirrorContext>) -> Result<()> {
    let mut reader = BufReader::new(stream);
    let mut request_line = String::new();
    let n = reader.read_line(&mut request_line).await?;
    if n == 0 {
        return Ok(());
    }
    let parts: Vec<&str> = request_line.split_whitespace().collect();
    if parts.len() < 2 {
        return write_json_response(
            reader.get_mut(),
            400,
            &json!({"error": "bad request"}),
            false,
        )
        .await;
    }
    let method = parts[0];
    let target = parts[1];

    let mut range_header: Option<String> = None;
    let mut total_header_bytes = n;
    let mut headers_too_large = total_header_bytes > MAX_HEADER_BYTES;
    if !headers_too_large {
        loop {
            let mut line = String::new();
            let read = reader.read_line(&mut line).await?;
            total_header_bytes += read;
            if total_header_bytes > MAX_HEADER_BYTES {
                headers_too_large = true;
                break;
            }
            if read == 0 || line == "\r\n" || line == "\n" {
                break;
            }
            if let Some((k, v)) = line.split_once(':')
                && k.trim().eq_ignore_ascii_case("range")
            {
                range_header = Some(v.trim().to_owned());
            }
        }
    }

    let stream = reader.get_mut();
    if headers_too_large {
        return write_json_response(
            stream,
            431,
            &json!({"error": "request header fields too large"}),
            method == "HEAD",
        )
        .await;
    }
    let head_only = method == "HEAD";
    if method != "GET" && !head_only {
        return write_json_response(
            stream,
            405,
            &json!({"error": "method not allowed; Uncentral HF_ENDPOINT mirror is read-only"}),
            false,
        )
        .await;
    }

    let Some(route) = parse_mirror_route(target) else {
        return write_json_response(
            stream,
            404,
            &json!({"error": "unsupported HF Hub route"}),
            head_only,
        )
        .await;
    };

    match route {
        MirrorRoute::Health => {
            let local = scan_local_assets(&ctx).await;
            let body = json!({
                "ok": true,
                "service": "uncentral-hf-mirror",
                "offline_p2p_only": ctx.config.offline_p2p_only,
                "local_assets": local.len(),
            });
            write_json_response(stream, 200, &body, head_only).await
        }
        MirrorRoute::ApiRepo {
            is_dataset,
            repo_id,
            rev,
        } => {
            let Some((model, source)) =
                resolve_or_fetch_asset(&ctx, &repo_id, &rev, is_dataset).await
            else {
                return write_json_response(
                    stream,
                    404,
                    &json!({"error": format!("repository '{repo_id}' not found locally or in P2P swarm")}),
                    head_only,
                )
                .await;
            };
            let sha = model.hf_revision.clone().unwrap_or_else(|| rev.clone());
            let siblings: Vec<serde_json::Value> = model
                .files
                .iter()
                .map(|f| {
                    json!({
                        "rfilename": f.relative_path,
                        "size": f.size_bytes,
                    })
                })
                .collect();
            let body = json!({
                "id": repo_id,
                "sha": sha,
                "private": false,
                "gated": false,
                "siblings": siblings,
                "uncentral_source": source,
            });
            write_json_response(stream, 200, &body, head_only).await
        }
        MirrorRoute::ApiTree {
            is_dataset,
            repo_id,
            rev,
        } => {
            let Some((model, _source)) =
                resolve_or_fetch_asset(&ctx, &repo_id, &rev, is_dataset).await
            else {
                return write_json_response(
                    stream,
                    404,
                    &json!({"error": "repository not found"}),
                    head_only,
                )
                .await;
            };
            let entries: Vec<serde_json::Value> = model
                .files
                .iter()
                .map(|f| {
                    let mut obj = json!({
                        "type": "file",
                        "path": f.relative_path,
                        "size": f.size_bytes,
                    });
                    if let Some(oid) = f.official_sha256.as_ref().or(f.computed_sha256.as_ref()) {
                        obj["lfs"] = json!({ "oid": oid, "size": f.size_bytes });
                    }
                    obj
                })
                .collect();
            write_json_response(stream, 200, &serde_json::Value::Array(entries), head_only).await
        }
        MirrorRoute::ResolveFile {
            is_dataset,
            repo_id,
            rev,
            rel_path,
        } => {
            let Some((model, source)) =
                resolve_or_fetch_asset(&ctx, &repo_id, &rev, is_dataset).await
            else {
                return write_json_response(
                    stream,
                    404,
                    &json!({"error": "repository not found"}),
                    head_only,
                )
                .await;
            };
            let Some(file_entry) = model.files.iter().find(|f| f.relative_path == rel_path) else {
                return write_json_response(
                    stream,
                    404,
                    &json!({"error": format!("file '{rel_path}' not found in '{repo_id}'")}),
                    head_only,
                )
                .await;
            };
            let commit = model.hf_revision.as_deref().unwrap_or(&rev);
            let etag = file_entry
                .official_sha256
                .as_deref()
                .or(file_entry.computed_sha256.as_deref())
                .or(file_entry.blake3_hex.as_deref())
                .unwrap_or("uncentral-local");
            serve_local_file(
                stream,
                &file_entry.disk_path,
                head_only,
                range_header.as_deref(),
                commit,
                etag,
                source,
            )
            .await
        }
    }
}

async fn scan_local_assets(ctx: &MirrorContext) -> Vec<DetectedModel> {
    let mut extra = ctx.config.extra_scan_dirs.clone();
    if let Some(store) = ctx.open_store()
        && let Ok(cfg) = store.load_config()
    {
        extra.extend(cfg.extra_scan_dirs);
    }
    let roots = ScanRoots::discover_default(&extra);
    scan_all_async(roots).await
}

async fn resolve_or_fetch_asset(
    ctx: &MirrorContext,
    repo_id: &str,
    rev: &str,
    is_dataset: bool,
) -> Option<(DetectedModel, &'static str)> {
    let local = scan_local_assets(ctx).await;
    if let Some(hit) = find_asset(&local, repo_id, is_dataset) {
        return Some((hit, "local-cache"));
    }

    // Load AppConfig synchronously before any `.await` so the task remains `Send`
    let app_config = ctx
        .open_store()
        .and_then(|s| s.load_config().ok())
        .unwrap_or_default();
    let spec = ModelEnsureSpec {
        repo_id: repo_id.to_owned(),
        rev: rev.to_owned(),
        verify: true,
        online: !ctx.config.offline_p2p_only,
        profile: crate::planner::ProfileParam::Auto,
        dataset: is_dataset,
        magnet: None,
        ipfs_cid: None,
        ipfs_gateways: Vec::new(),
        peers: Vec::new(),
        extra_dirs: ctx.config.extra_scan_dirs.clone(),
    };
    if ensure_model_for_mirror(&spec, &ctx.paths, &app_config, ctx.config.offline_p2p_only)
        .await
        .is_ok()
    {
        let refreshed = scan_local_assets(ctx).await;
        if let Some(hit) = find_asset(&refreshed, repo_id, is_dataset) {
            return Some((hit, "p2p-swarm"));
        }
    }

    None
}

fn find_asset(models: &[DetectedModel], repo_id: &str, is_dataset: bool) -> Option<DetectedModel> {
    let needle = repo_id.trim();
    models
        .iter()
        .find(|m| {
            m.is_dataset() == is_dataset
                && !m.verification.is_corrupted()
                && (m
                    .hf_repo_id
                    .as_deref()
                    .is_some_and(|r| r.eq_ignore_ascii_case(needle))
                    || m.display_name.eq_ignore_ascii_case(needle))
        })
        .cloned()
}

async fn serve_local_file(
    stream: &mut TcpStream,
    disk_path: &Path,
    head_only: bool,
    range_header: Option<&str>,
    commit: &str,
    etag: &str,
    source: &str,
) -> Result<()> {
    let mut file = tokio::fs::File::open(disk_path).await?;
    let total_len = file.metadata().await?.len();

    let (status_line, start, end) =
        match range_header.map(|rh| parse_range_directive(rh, total_len)) {
            Some(RangeDirective::Satisfiable(s, e)) => ("HTTP/1.1 206 Partial Content", s, e),
            Some(RangeDirective::Unsatisfiable) => {
                // RFC 9110 §14.1.2: unsatisfiable `bytes=` range MUST return 416 with `bytes */<len>`.
                let header = format!(
                    "HTTP/1.1 416 Range Not Satisfiable\r\n\
                 Content-Range: bytes */{total_len}\r\n\
                 Content-Length: 0\r\n\
                 Connection: close\r\n\r\n"
                );
                stream.write_all(header.as_bytes()).await?;
                stream.flush().await?;
                return Ok(());
            }
            None | Some(RangeDirective::Ignore) => {
                if total_len == 0 {
                    ("HTTP/1.1 200 OK", 0, 0)
                } else {
                    ("HTTP/1.1 200 OK", 0, total_len - 1)
                }
            }
        };

    let content_len = if total_len == 0 { 0 } else { end - start + 1 };
    let mut headers = format!(
        "{status_line}\r\n\
         Content-Type: application/octet-stream\r\n\
         Accept-Ranges: bytes\r\n\
         Content-Length: {content_len}\r\n\
         ETag: \"{etag}\"\r\n\
         X-Repo-Commit: {commit}\r\n\
         X-Uncentral-Source: {source}\r\n\
         Connection: close\r\n"
    );
    if status_line.contains("206") {
        let _ = write!(
            headers,
            "Content-Range: bytes {start}-{end}/{total_len}\r\n"
        );
    }
    headers.push_str("\r\n");
    stream.write_all(headers.as_bytes()).await?;

    if !head_only && content_len > 0 {
        file.seek(SeekFrom::Start(start)).await?;
        let mut remaining = content_len;
        let mut buf = vec![0u8; 64 * 1024];
        while remaining > 0 {
            let want = remaining.min(buf.len() as u64) as usize;
            let n = file.read(&mut buf[..want]).await?;
            if n == 0 {
                break;
            }
            stream.write_all(&buf[..n]).await?;
            remaining -= n as u64;
        }
    }
    stream.flush().await?;
    Ok(())
}

async fn write_json_response(
    stream: &mut TcpStream,
    status: u16,
    body: &serde_json::Value,
    head_only: bool,
) -> Result<()> {
    let reason = match status {
        200 => "OK",
        400 => "Bad Request",
        404 => "Not Found",
        405 => "Method Not Allowed",
        431 => "Request Header Fields Too Large",
        _ => "Error",
    };
    let bytes = serde_json::to_vec(body)?;
    let header = format!(
        "HTTP/1.1 {status} {reason}\r\n\
         Content-Type: application/json\r\n\
         Content-Length: {}\r\n\
         Connection: close\r\n\r\n",
        bytes.len()
    );
    stream.write_all(header.as_bytes()).await?;
    if !head_only {
        stream.write_all(&bytes).await?;
    }
    stream.flush().await?;
    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RangeDirective {
    /// Valid single `bytes=` sub-range `[start, end]`.
    Satisfiable(u64, u64),
    /// Syntactically valid single `bytes=` range that cannot be satisfied for `total_len`.
    Unsatisfiable,
    /// Unknown range unit (e.g. `items=0-5`) or unsupported multi-range (`bytes=0-3, 10-13`):
    /// RFC 9110 §14.1.2 / §14.2 requires ignoring the Range header and serving `200 OK`.
    Ignore,
}

fn parse_range_directive(header: &str, total_len: u64) -> RangeDirective {
    let trimmed = header.trim();
    let Some(spec) = trimmed.strip_prefix("bytes=") else {
        return RangeDirective::Ignore;
    };
    if spec.contains(',') {
        return RangeDirective::Ignore;
    }
    match parse_byte_range(trimmed, total_len) {
        Some((s, e)) => RangeDirective::Satisfiable(s, e),
        None => RangeDirective::Unsatisfiable,
    }
}

fn parse_byte_range(header: &str, total_len: u64) -> Option<(u64, u64)> {
    if total_len == 0 {
        return None;
    }
    let spec = header.trim().strip_prefix("bytes=")?;
    let first = spec.split(',').next()?.trim();
    let (s_str, e_str) = first.split_once('-')?;
    if s_str.is_empty() {
        let suffix: u64 = e_str.parse().ok()?;
        if suffix == 0 {
            return None;
        }
        let start = total_len.saturating_sub(suffix);
        return Some((start, total_len - 1));
    }
    let start: u64 = s_str.parse().ok()?;
    if start >= total_len {
        return None;
    }
    let end = if e_str.is_empty() {
        total_len - 1
    } else {
        e_str.parse::<u64>().ok()?.min(total_len - 1)
    };
    if end < start {
        return None;
    }
    Some((start, end))
}

fn is_safe_repo_id(repo_id: &str) -> bool {
    let parts: Vec<&str> = repo_id.split('/').collect();
    parts.len() == 2
        && parts
            .iter()
            .all(|p| !p.is_empty() && *p != "." && *p != "..")
        && repo_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'-' | b'_' | b'.'))
}

fn is_safe_rev(rev: &str) -> bool {
    !rev.is_empty()
        && rev != "."
        && rev != ".."
        && !rev.contains("..")
        && rev
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

fn is_safe_rel_path(rel: &str) -> bool {
    if rel.is_empty() || rel.contains('\0') || rel.contains('\\') || rel.contains(':') {
        return false;
    }
    Path::new(rel)
        .components()
        .all(|c| matches!(c, Component::Normal(s) if !s.is_empty()))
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

#[cfg(test)]
mod tests {
    use super::*;
    use uncentral_crypto::MasterKey;

    #[test]
    fn route_parser_handles_models_datasets_and_blocks_traversal() {
        assert_eq!(
            parse_mirror_route("/api/models/Qwen/Qwen2.5-0.5B"),
            Some(MirrorRoute::ApiRepo {
                is_dataset: false,
                repo_id: String::from("Qwen/Qwen2.5-0.5B"),
                rev: String::from("main"),
            })
        );
        assert_eq!(
            parse_mirror_route("/datasets/open/clean-ds/resolve/main/data/train.parquet"),
            Some(MirrorRoute::ResolveFile {
                is_dataset: true,
                repo_id: String::from("open/clean-ds"),
                rev: String::from("main"),
                rel_path: String::from("data/train.parquet"),
            })
        );
        assert_eq!(
            parse_mirror_route("/org/repo/resolve/main/../../etc/passwd"),
            None
        );
        assert_eq!(parse_byte_range("bytes=4-9", 20), Some((4, 9)));
        assert_eq!(parse_byte_range("bytes=-5", 20), Some((15, 19)));
    }

    #[tokio::test]
    async fn local_hf_mirror_serves_cached_dataset_metadata_and_byte_ranges() {
        let dir = tempfile::tempdir().unwrap();
        let hub = dir.path().join("hub");
        let snap = hub
            .join("datasets--open--mirror-ds")
            .join("snapshots")
            .join("rev42");
        std::fs::create_dir_all(snap.join("data")).unwrap();
        std::fs::write(
            snap.join("README.md"),
            "---\nlicense: odc-by\n---\n# Mirror DS\n",
        )
        .unwrap();
        let payload = b"PAR1hello-from-uncentral-mirrorPAR1";
        std::fs::write(snap.join("data/train.parquet"), payload).unwrap();

        let paths = AppPaths {
            data_dir: dir.path().join("data"),
            cache_dir: dir.path().join("cache"),
            runtime_dir: dir.path().join("run"),
            staging_dir: dir.path().join("staging"),
            db_path: dir.path().join("data/uncentral.db"),
        };
        paths.ensure_dirs().unwrap();
        let master = MasterKey::generate();
        let dek = master.derive_db_key().unwrap();
        let wrap = master.derive_identity_wrap_key().unwrap();
        let _store = EncryptedStore::open(&paths.db_path, dek, wrap).unwrap();

        let mirror = LocalHfMirror::bind(
            MirrorConfig {
                port: 0,
                offline_p2p_only: true,
                extra_scan_dirs: vec![hub],
            },
            paths,
            master,
        )
        .await
        .unwrap();
        let addr = mirror.local_addr();
        let server = tokio::spawn(async move {
            let _ = mirror.serve().await;
        });

        let client = reqwest::Client::builder().no_proxy().build().unwrap();
        let base = format!("http://{addr}");

        // 1. Metadata API
        let api_json: serde_json::Value = client
            .get(format!("{base}/api/datasets/open/mirror-ds"))
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(api_json["id"], "open/mirror-ds");
        assert_eq!(api_json["sha"], "rev42");
        assert_eq!(api_json["uncentral_source"], "local-cache");

        // 2. HTTP Range file resolve
        let resp = client
            .get(format!(
                "{base}/datasets/open/mirror-ds/resolve/main/data/train.parquet"
            ))
            .header("Range", "bytes=4-13")
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status().as_u16(), 206);
        assert_eq!(
            resp.headers()
                .get("x-uncentral-source")
                .and_then(|v| v.to_str().ok()),
            Some("local-cache")
        );
        assert_eq!(resp.bytes().await.unwrap().as_ref(), &payload[4..=13]);

        server.abort();
    }
}
