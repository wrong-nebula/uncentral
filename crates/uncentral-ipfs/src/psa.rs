//! Standard IPFS Pinning Service API (PSA v1) client.
//!
//! Interoperates with any PSA v1 compliant provider (Pinata, Filebase, 4EVERLAND, or self-hosted
//! PSA servers) using bearer-token authentication and Stealth `socks5h://` routing.

use serde::{Deserialize, Serialize};
use uncentral_core::NetworkMode;
use url::Url;

use crate::IpfsError;
use crate::gateway_client::{build_ipfs_http_client, sanitize_gateway_url};

const MAX_PSA_ERROR_BYTES: usize = 4096;

/// Validates a PSA v1 provider endpoint: requires `https://` for all remote hosts (preventing
/// cleartext bearer-token disclosure and private-LAN / IMDS SSRF), allowing `http://` only for
/// local loopback testing/self-hosted gateways.
fn sanitize_psa_endpoint(endpoint: &str) -> Result<Url, IpfsError> {
    let clean = sanitize_gateway_url(endpoint).ok_or_else(|| {
        IpfsError::Provider(format!(
            "refusing unsafe or non-HTTPS PSA endpoint '{endpoint}'"
        ))
    })?;
    Url::parse(&clean).map_err(|e| IpfsError::Provider(format!("invalid PSA endpoint URL: {e}")))
}

fn validate_psa_request_id(request_id: &str) -> Result<&str, IpfsError> {
    let id = request_id.trim();
    if id.is_empty()
        || id == "."
        || id == ".."
        || id.len() > 256
        || id
            .bytes()
            .any(|b| b <= 0x20 || b == 0x7f || matches!(b, b'/' | b'\\' | b'?' | b'#' | b'%'))
    {
        return Err(IpfsError::Provider(format!(
            "invalid PSA request_id '{request_id}'"
        )));
    }
    Ok(id)
}

async fn read_bounded_error_text(mut resp: reqwest::Response) -> String {
    let mut buf = Vec::new();
    while let Ok(Some(chunk)) = resp.chunk().await {
        let take = chunk
            .len()
            .min(MAX_PSA_ERROR_BYTES.saturating_sub(buf.len()));
        buf.extend_from_slice(&chunk[..take]);
        if buf.len() >= MAX_PSA_ERROR_BYTES {
            break;
        }
    }
    String::from_utf8_lossy(&buf).into_owned()
}

/// Pin request payload sent to `POST /pins`.
#[derive(Debug, Clone, Serialize)]
pub struct PsaPinRequest {
    pub cid: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub origins: Vec<String>,
}

/// Pin object returned inside a PSA v1 pin status response.
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct PsaPinObject {
    pub cid: String,
    #[serde(default)]
    pub name: Option<String>,
}

/// Pin status record returned by `POST /pins` or `GET /pins`.
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct PsaPinStatus {
    pub requestid: String,
    pub status: String,
    #[serde(default)]
    pub created: Option<String>,
    pub pin: PsaPinObject,
    #[serde(default)]
    pub delegates: Vec<String>,
}

#[derive(Debug, Deserialize)]
struct PsaListResponse {
    #[serde(default)]
    results: Vec<PsaPinStatus>,
}

/// Submits a pin request (`POST <endpoint>/pins`) for `cid`, optionally supplying our node's
/// `origins` multiaddrs so the provider fetches directly from our self-contained IPFS node.
pub async fn psa_pin_cid(
    endpoint: &str,
    bearer_token: &str,
    req: &PsaPinRequest,
    mode: &NetworkMode,
) -> Result<PsaPinStatus, IpfsError> {
    let mut url = sanitize_psa_endpoint(endpoint)?;
    url.path_segments_mut()
        .map_err(|()| IpfsError::Provider(String::from("PSA endpoint cannot be a base URL")))?
        .pop_if_empty()
        .push("pins");
    let client = build_ipfs_http_client(mode)?;
    let resp = client
        .post(url)
        .bearer_auth(bearer_token)
        .json(req)
        .send()
        .await?;
    if !resp.status().is_success() {
        let status = resp.status();
        let text = read_bounded_error_text(resp).await;
        return Err(IpfsError::Provider(format!(
            "PSA pin failed ({status}): {text}"
        )));
    }
    Ok(resp.json::<PsaPinStatus>().await?)
}

/// Queries pin statuses (`GET <endpoint>/pins`) optionally filtered by `cid`.
pub async fn psa_list_pins(
    endpoint: &str,
    bearer_token: &str,
    cid_filter: Option<&str>,
    mode: &NetworkMode,
) -> Result<Vec<PsaPinStatus>, IpfsError> {
    let mut url = sanitize_psa_endpoint(endpoint)?;
    url.path_segments_mut()
        .map_err(|()| IpfsError::Provider(String::from("PSA endpoint cannot be a base URL")))?
        .pop_if_empty()
        .push("pins");
    if let Some(cid) = cid_filter.map(str::trim).filter(|c| !c.is_empty()) {
        url.query_pairs_mut().append_pair("cid", cid);
    }
    let client = build_ipfs_http_client(mode)?;
    let resp = client.get(url).bearer_auth(bearer_token).send().await?;
    if !resp.status().is_success() {
        let status = resp.status();
        let text = read_bounded_error_text(resp).await;
        return Err(IpfsError::Provider(format!(
            "PSA list failed ({status}): {text}"
        )));
    }
    let parsed: PsaListResponse = resp.json().await?;
    Ok(parsed.results)
}

/// Removes a pin by `request_id` (`DELETE <endpoint>/pins/{request_id}`).
pub async fn psa_delete_pin(
    endpoint: &str,
    bearer_token: &str,
    request_id: &str,
    mode: &NetworkMode,
) -> Result<(), IpfsError> {
    let safe_id = validate_psa_request_id(request_id)?;
    let mut url = sanitize_psa_endpoint(endpoint)?;
    url.path_segments_mut()
        .map_err(|()| IpfsError::Provider(String::from("PSA endpoint cannot be a base URL")))?
        .pop_if_empty()
        .push("pins")
        .push(safe_id);
    let client = build_ipfs_http_client(mode)?;
    let resp = client.delete(url).bearer_auth(bearer_token).send().await?;
    if !resp.status().is_success() {
        let status = resp.status();
        let text = read_bounded_error_text(resp).await;
        return Err(IpfsError::Provider(format!(
            "PSA delete failed ({status}): {text}"
        )));
    }
    Ok(())
}
