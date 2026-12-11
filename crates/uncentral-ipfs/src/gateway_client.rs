//! IPIP-402 Trustless IPFS Gateway fetcher with per-block SHA-256 CID verification,
//! pre-download 5-layer dataset anti-malware guard, and Stealth `socks5h://` routing.

use std::collections::BTreeMap;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::time::Duration;

use sha2::{Digest, Sha256};
use tokio::io::AsyncWriteExt;
use tracing::{debug, warn};
use uncentral_core::NetworkMode;
use uncentral_scanner::dataset_guard::{
    validate_dataset_file_on_disk, validate_torrent_file_list_for_dataset,
};
use url::Url;

use crate::IpfsError;
use crate::cid::{CODEC_DAG_PB, CODEC_RAW, Cid};
use crate::unixfs::{PbNode, UnixFsData, UnixFsType};

const MAX_BLOCK_BYTES: usize = 8 * 1024 * 1024;
const MAX_DAG_DEPTH: usize = 32;
const MAX_DAG_CACHE_ENTRIES: usize = 2048;
const MAX_DAG_CACHE_BYTES: usize = 32 * 1024 * 1024;

/// Validates an IPFS Trustless Gateway or PSA base URL against SSRF and cleartext leakage:
/// - Rejects embedded credentials (`user:pass@`), query strings, and fragments.
/// - Allows `http://` ONLY for explicit loopback (`127.0.0.1`, `[::1]`, `localhost`) so the local
///   embedded Trustless Gateway works while blocking remote cleartext and private-LAN / IMDS SSRF.
/// - Requires `https://` and a public (non-private, non-link-local, non-unspecified) host for all
///   remote endpoints.
pub fn sanitize_gateway_url(raw: &str) -> Option<String> {
    let parsed = Url::parse(raw.trim()).ok()?;
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return None;
    }
    if parsed.query().is_some() || parsed.fragment().is_some() {
        return None;
    }
    let host = parsed.host()?;
    let is_loopback = match host {
        url::Host::Domain(d) => d.eq_ignore_ascii_case("localhost"),
        url::Host::Ipv4(ip) => ip.is_loopback(),
        url::Host::Ipv6(ip) => ip.is_loopback(),
    };

    match parsed.scheme() {
        "http" => {
            if !is_loopback {
                return None;
            }
        }
        "https" => {
            if !is_loopback && is_forbidden_remote_host(&host) {
                return None;
            }
        }
        _ => return None,
    }
    Some(parsed.as_str().trim_end_matches('/').to_owned())
}

fn is_forbidden_remote_host(host: &url::Host<&str>) -> bool {
    match host {
        url::Host::Domain(d) => {
            let lower = d.trim_end_matches('.').to_ascii_lowercase();
            lower == "localhost"
                || lower
                    .rsplit('.')
                    .next()
                    .is_some_and(|tld| matches!(tld, "localhost" | "local" | "internal"))
        }
        url::Host::Ipv4(v4) => is_non_public_ip(IpAddr::V4(*v4)),
        url::Host::Ipv6(v6) => is_non_public_ip(IpAddr::V6(*v6)),
    }
}

fn is_non_public_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            v4.is_private()
                || v4.is_loopback()
                || v4.is_link_local()
                || v4.is_broadcast()
                || v4.is_documentation()
                || v4.is_unspecified()
                || v4.is_multicast()
                || (v4.octets()[0] == 100 && (v4.octets()[1] & 0b1100_0000) == 64)
        }
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return is_non_public_ip(IpAddr::V4(v4));
            }
            v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || (v6.segments()[0] & 0xfe00) == 0xfc00
                || (v6.segments()[0] & 0xffc0) == 0xfe80
        }
    }
}

/// Downloaded and SHA-256-verified file written into a staging directory.
#[derive(Debug, Clone)]
pub struct DownloadedIpfsFile {
    pub relative_path: String,
    pub staged_path: PathBuf,
    pub size_bytes: u64,
    pub sha256_hex: String,
}

/// Builds a `reqwest::Client` that strictly enforces Stealth `socks5h://` routing (disabling
/// ambient system proxy env vars, stripping `Referer`, and using a neutral `User-Agent`) when active.
pub fn build_ipfs_http_client(mode: &NetworkMode) -> Result<reqwest::Client, IpfsError> {
    let mut builder = reqwest::Client::builder()
        .timeout(Duration::from_secs(60))
        .connect_timeout(Duration::from_secs(15))
        .referer(false)
        .user_agent(if mode.is_stealth() {
            "Mozilla/5.0"
        } else {
            "Uncentral-IPFS/0.1"
        });
    if let Some(socks5h) = mode
        .stealth_socks5h_proxy()
        .map_err(|e| IpfsError::StealthBlocked(e.to_owned()))?
    {
        builder = builder.no_proxy().proxy(reqwest::Proxy::all(&socks5h)?);
    }
    Ok(builder.build()?)
}

/// Fetches a single raw block (`GET <gateway>/ipfs/<cid>?format=raw`) with failover across
/// sanitized `gateways`, streaming size enforcement (`<= 8 MiB`), and strict local SHA-256
/// verification against `cid`.
pub async fn fetch_verified_block(
    client: &reqwest::Client,
    gateways: &[String],
    cid: &Cid,
) -> Result<Vec<u8>, IpfsError> {
    if gateways.is_empty() {
        return Err(IpfsError::Gateway(String::from(
            "no IPFS trustless gateways configured",
        )));
    }
    let cid_str = cid.to_string_v1();
    let mut last_err = String::from("no valid gateways tried");

    for gw in gateways {
        let Some(base) = sanitize_gateway_url(gw) else {
            warn!(gateway = %gw, "rejecting unsafe or non-HTTPS IPFS gateway URL");
            last_err = format!("rejected unsafe gateway URL '{gw}'");
            continue;
        };
        let url = format!("{base}/ipfs/{cid_str}?format=raw");
        match client
            .get(&url)
            .header(reqwest::header::ACCEPT, "application/vnd.ipld.raw")
            .send()
            .await
        {
            Ok(mut resp) if resp.status().is_success() => {
                if let Some(cl) = resp.content_length()
                    && cl > MAX_BLOCK_BYTES as u64
                {
                    last_err =
                        format!("block from {base} advertised {cl} > {MAX_BLOCK_BYTES} bytes");
                    continue;
                }
                let mut bytes = Vec::new();
                let mut read_failed = false;
                loop {
                    match resp.chunk().await {
                        Ok(Some(chunk)) => {
                            if bytes.len().saturating_add(chunk.len()) > MAX_BLOCK_BYTES {
                                last_err = format!(
                                    "block stream from {base} exceeded {MAX_BLOCK_BYTES} bytes"
                                );
                                read_failed = true;
                                break;
                            }
                            bytes.extend_from_slice(&chunk);
                        }
                        Ok(None) => break,
                        Err(e) => {
                            last_err = format!("{base}: body read error: {e}");
                            read_failed = true;
                            break;
                        }
                    }
                }
                if read_failed {
                    continue;
                }
                if !cid.verify_bytes(&bytes) {
                    warn!(gateway = %base, cid = %cid_str, "IPFS gateway returned tampered block; rejecting");
                    last_err = format!("SHA-256 CID mismatch from {base}");
                    continue;
                }
                return Ok(bytes);
            }
            Ok(resp) => {
                last_err = format!("{base}: HTTP {}", resp.status());
            }
            Err(e) => {
                last_err = format!("{base}: {e}");
            }
        }
    }

    Err(IpfsError::Gateway(format!(
        "failed to fetch verified block {cid_str} from {} gateway(s): {last_err}",
        gateways.len()
    )))
}

#[derive(Debug, Clone)]
struct PlannedFile {
    relative_path: String,
    cid: Cid,
}

/// Downloads an entire UnixFS directory (or single file) by root `cid` from Trustless Gateways
/// into `staging_dir`, verifying every single block's SHA-256 CID and enforcing the 5-layer
/// pure-data anti-malware guard when `is_dataset == true`.
pub async fn download_cid_to_staging(
    root_cid: &Cid,
    gateways: &[String],
    staging_dir: &Path,
    is_dataset: bool,
    single_file_fallback_name: Option<&str>,
    mode: &NetworkMode,
) -> Result<Vec<DownloadedIpfsFile>, IpfsError> {
    let client = build_ipfs_http_client(mode)?;
    let mut dag_cache: BTreeMap<Cid, Vec<u8>> = BTreeMap::new();
    let mut planned: Vec<PlannedFile> = Vec::new();

    // 1. Walk directory DAG first (zero weight payload downloaded yet!)
    collect_directory_plan(
        &client,
        gateways,
        root_cid,
        "",
        0,
        single_file_fallback_name,
        &mut dag_cache,
        &mut planned,
    )
    .await?;

    if planned.is_empty() {
        return Err(IpfsError::InvalidDag(format!(
            "IPFS root {root_cid} contained no downloadable files"
        )));
    }

    // 2. Enforce pre-download dataset anti-malware guard on the complete file list
    if is_dataset {
        let rel_list: Vec<String> = planned.iter().map(|p| p.relative_path.clone()).collect();
        validate_torrent_file_list_for_dataset(&rel_list).map_err(IpfsError::DatasetRejected)?;
    }

    tokio::fs::create_dir_all(staging_dir).await?;

    // 3. Stream & verify every file's UnixFS leaf blocks into staging
    let mut out = Vec::with_capacity(planned.len());
    for entry in &planned {
        let dest = safe_staging_path(staging_dir, &entry.relative_path)?;
        if let Some(parent) = dest.parent() {
            tokio::fs::create_dir_all(parent).await?;
        }
        let mut file = tokio::fs::File::create(&dest).await?;
        let mut file_hasher = Sha256::new();
        let mut written = 0u64;

        write_unixfs_file(
            &client,
            gateways,
            &entry.cid,
            0,
            &mut dag_cache,
            &mut file,
            &mut file_hasher,
            &mut written,
        )
        .await?;
        file.flush().await?;
        drop(file);

        if is_dataset {
            validate_dataset_file_on_disk(&entry.relative_path, &dest)
                .map_err(IpfsError::DatasetRejected)?;
        }

        let sha256_hex = hex::encode(sha2::Digest::finalize(file_hasher));
        debug!(file = %entry.relative_path, bytes = written, sha256 = %sha256_hex, "verified IPFS file staged");
        out.push(DownloadedIpfsFile {
            relative_path: entry.relative_path.clone(),
            staged_path: dest,
            size_bytes: written,
            sha256_hex,
        });
    }

    Ok(out)
}

#[allow(clippy::too_many_arguments)]
fn collect_directory_plan<'a>(
    client: &'a reqwest::Client,
    gateways: &'a [String],
    cid: &'a Cid,
    prefix: &'a str,
    depth: usize,
    single_file_fallback_name: Option<&'a str>,
    dag_cache: &'a mut BTreeMap<Cid, Vec<u8>>,
    out: &'a mut Vec<PlannedFile>,
) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<(), IpfsError>> + Send + 'a>> {
    Box::pin(async move {
        if depth > MAX_DAG_DEPTH {
            return Err(IpfsError::InvalidDag(String::from(
                "IPFS DAG exceeded maximum nesting depth",
            )));
        }
        let block = if let Some(b) = dag_cache.get(cid) {
            b.clone()
        } else {
            let b = fetch_verified_block(client, gateways, cid).await?;
            let current_cache_bytes: usize = dag_cache.values().map(Vec::len).sum();
            if dag_cache.len() < MAX_DAG_CACHE_ENTRIES
                && current_cache_bytes.saturating_add(b.len()) <= MAX_DAG_CACHE_BYTES
            {
                dag_cache.insert(*cid, b.clone());
            }
            b
        };

        if cid.codec == CODEC_RAW {
            let rel = if prefix.is_empty() {
                single_file_fallback_name.unwrap_or("model.bin").to_owned()
            } else {
                prefix.to_owned()
            };
            validate_safe_relpath(&rel)?;
            out.push(PlannedFile {
                relative_path: rel,
                cid: *cid,
            });
            return Ok(());
        }

        if cid.codec != CODEC_DAG_PB {
            return Err(IpfsError::InvalidDag(format!(
                "unsupported codec 0x{:x} in UnixFS walk",
                cid.codec
            )));
        }

        let pb = PbNode::decode(&block)?;
        let ufs = match pb.data.as_deref() {
            Some(d) => UnixFsData::decode(d)?,
            None => {
                return Err(IpfsError::InvalidDag(String::from(
                    "DAG-PB node missing UnixFS data",
                )));
            }
        };

        match ufs.kind {
            UnixFsType::Directory => {
                for link in &pb.links {
                    let name = link.name.as_deref().unwrap_or("").trim();
                    if name.is_empty()
                        || name == "."
                        || name == ".."
                        || name.contains('/')
                        || name.contains('\\')
                        || name.contains('\0')
                    {
                        return Err(IpfsError::InvalidDag(format!(
                            "unsafe directory entry name '{name}' in UnixFS node {cid}"
                        )));
                    }
                    let child_rel = if prefix.is_empty() {
                        name.to_owned()
                    } else {
                        format!("{prefix}/{name}")
                    };
                    collect_directory_plan(
                        client,
                        gateways,
                        &link.hash,
                        &child_rel,
                        depth + 1,
                        None,
                        dag_cache,
                        out,
                    )
                    .await?;
                }
            }
            UnixFsType::File | UnixFsType::Raw => {
                let rel = if prefix.is_empty() {
                    single_file_fallback_name.unwrap_or("model.bin").to_owned()
                } else {
                    prefix.to_owned()
                };
                validate_safe_relpath(&rel)?;
                out.push(PlannedFile {
                    relative_path: rel,
                    cid: *cid,
                });
            }
            UnixFsType::Symlink => {
                return Err(IpfsError::InvalidDag(String::from(
                    "refusing symlink entry in untrusted IPFS UnixFS DAG",
                )));
            }
            other => {
                return Err(IpfsError::InvalidDag(format!(
                    "unsupported UnixFS node type {other:?}"
                )));
            }
        }
        Ok(())
    })
}

#[allow(clippy::too_many_arguments)]
fn write_unixfs_file<'a>(
    client: &'a reqwest::Client,
    gateways: &'a [String],
    cid: &'a Cid,
    depth: usize,
    dag_cache: &'a mut BTreeMap<Cid, Vec<u8>>,
    file: &'a mut tokio::fs::File,
    hasher: &'a mut sha2::Sha256,
    written: &'a mut u64,
) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<(), IpfsError>> + Send + 'a>> {
    Box::pin(async move {
        if depth > MAX_DAG_DEPTH {
            return Err(IpfsError::InvalidDag(String::from(
                "file DAG exceeded maximum nesting depth",
            )));
        }
        let block = if let Some(b) = dag_cache.remove(cid) {
            b
        } else {
            fetch_verified_block(client, gateways, cid).await?
        };

        if cid.codec == CODEC_RAW {
            file.write_all(&block).await?;
            sha2::Digest::update(hasher, &block);
            *written = written.saturating_add(block.len() as u64);
            return Ok(());
        }

        let pb = PbNode::decode(&block)?;
        let ufs = match pb.data.as_deref() {
            Some(d) => UnixFsData::decode(d)?,
            None => {
                return Err(IpfsError::InvalidDag(String::from(
                    "file DAG-PB node missing UnixFS data",
                )));
            }
        };
        if !ufs.data.is_empty() {
            file.write_all(&ufs.data).await?;
            sha2::Digest::update(hasher, &ufs.data);
            *written = written.saturating_add(ufs.data.len() as u64);
        }
        for link in &pb.links {
            write_unixfs_file(
                client,
                gateways,
                &link.hash,
                depth + 1,
                dag_cache,
                file,
                hasher,
                written,
            )
            .await?;
        }
        Ok(())
    })
}

fn validate_safe_relpath(rel: &str) -> Result<(), IpfsError> {
    if rel.is_empty()
        || rel.starts_with('/')
        || rel.contains('\\')
        || rel.contains('\0')
        || rel
            .split('/')
            .any(|seg| seg.is_empty() || seg == "." || seg == "..")
    {
        return Err(IpfsError::InvalidDag(format!(
            "unsafe relative path '{rel}'"
        )));
    }
    Ok(())
}

fn safe_staging_path(staging_dir: &Path, rel: &str) -> Result<PathBuf, IpfsError> {
    validate_safe_relpath(rel)?;
    let mut out = staging_dir.to_path_buf();
    for seg in rel.split('/') {
        out.push(seg);
    }
    Ok(out)
}
