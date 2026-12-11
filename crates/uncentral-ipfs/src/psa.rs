//! Standard IPFS Pinning Service API (PSA v1) client.
//!
//! Interoperates with any PSA v1 compliant provider (Pinata, Filebase, 4EVERLAND, or self-hosted
//! PSA servers) using bearer-token authentication and Stealth `socks5h://` routing.

use serde::{Deserialize, Serialize};
use uncentral_core::NetworkMode;

use crate::IpfsError;
use crate::gateway_client::build_ipfs_http_client;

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
    let client = build_ipfs_http_client(mode)?;
    let url = format!("{}/pins", endpoint.trim().trim_end_matches('/'));
    let resp = client
        .post(&url)
        .bearer_auth(bearer_token)
        .json(req)
        .send()
        .await?;
    if !resp.status().is_success() {
        let status = resp.status();
        let text = resp.text().await.unwrap_or_default();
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
    let client = build_ipfs_http_client(mode)?;
    let mut url = format!("{}/pins", endpoint.trim().trim_end_matches('/'));
    if let Some(cid) = cid_filter {
        url.push_str("?cid=");
        url.push_str(cid);
    }
    let resp = client.get(&url).bearer_auth(bearer_token).send().await?;
    if !resp.status().is_success() {
        let status = resp.status();
        let text = resp.text().await.unwrap_or_default();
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
    let client = build_ipfs_http_client(mode)?;
    let url = format!(
        "{}/pins/{}",
        endpoint.trim().trim_end_matches('/'),
        request_id
    );
    let resp = client.delete(&url).bearer_auth(bearer_token).send().await?;
    if !resp.status().is_success() {
        let status = resp.status();
        let text = resp.text().await.unwrap_or_default();
        return Err(IpfsError::Provider(format!(
            "PSA delete failed ({status}): {text}"
        )));
    }
    Ok(())
}
