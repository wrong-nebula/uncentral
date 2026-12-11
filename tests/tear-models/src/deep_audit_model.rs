//! Wave 3 Deep-Audit Tear Models:
//! 1. `scanner-publish-exfil`: HF symlink escape, Ollama manifest traversal/size-inflation,
//!    publisher `.git/` PII leak, and YAML multi-license auto-seed bypass.
//! 2. `bencode-mcp-protocol`: Bencode unsorted/duplicate-key smuggling and MCP Content-Length
//!    smuggling, Content-Type-first framing, and non-object JSON-RPC requests.
//! 3. `discovery-leaderboard-integrity`: PirateFace `.torrent` SSRF/authority-confusion,
//!    Nostr NIP-94 `url` validation / NIP-01 lowercase hex / non-magnet URLs, and
//!    leaderboard case-confusion Sybil deduplication.

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tear_host::{Choice, Failure, Host, HostCtx, Hosts, Sent, Test, TestInfo, World, expect_eq};
use tokio::io::BufReader;
use tokio::runtime::Runtime;
use uncentral_agent::mcp::serve_streams;
use uncentral_agent::publish::{PublishOptions, publish_local_asset};
use uncentral_core::AppConfig;
use uncentral_crypto::{LocalIdentity, MasterKey};
use uncentral_discovery::openface::{OPENFACE_API_BASE, OpenFaceAttestation, OpenFaceListing};
use uncentral_discovery::pirateface::{PIRATEFACE_API_BASE, PirateFaceListing};
use uncentral_discovery::{
    KIND_NIP94_FILE_METADATA, NostrEvent, TOPIC_OPENWEIGHTS_DATASET,
    parse_and_verify_nip94_listing, parse_magnet_infohashes, parse_magnet_web_seeds,
};
use uncentral_hasher::bencode::BencodeValue;
use uncentral_license::detect_model_license;
use uncentral_platform::AppPaths;
use uncentral_points::{
    LocalPointsState, aggregate_verified_leaderboard, build_signed_leaderboard_entry,
};
use uncentral_scanner::{ScanRoots, scan_all_async, scan_ollama_dir};
use uncentral_storage::EncryptedStore;

// ============================================================================
// Model 12: scanner-publish-exfil
// ============================================================================

#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum ExfilAction {
    /// Symlink inside HF cache snapshot pointing to an external secret file.
    HfSnapshotSymlinkEscape,
    /// Ollama manifest referencing `../../secret.key` via `layer.digest`.
    OllamaDigestTraversal,
    /// Ollama manifest inflating `layer.size` far beyond the real file size on disk.
    OllamaInflatedLayerSize,
    /// `publish_local_asset` on a repo containing a `.git/config` with private email/token.
    PublishGitConfigLeak,
    /// HF model card with multi-line YAML `license:\n- mit\n- llama3.1\n` + permissive `LICENSE` file.
    MultiLicenseYamlBypass,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ExfilReply {
    pub leaked_or_bypassed: bool,
    pub detail: String,
}

pub struct ExfilHost;

impl Host for ExfilHost {
    type App = Runtime;
    type Action = ExfilAction;
    type Reply = ExfilReply;
    type Snap = ();

    fn open(&self, _ctx: &HostCtx) -> Result<Runtime, Failure> {
        Runtime::new().map_err(|e| Failure::assert("open-rt", e.to_string()))
    }

    fn act(
        &self,
        rt: &mut Runtime,
        action: ExfilAction,
        _ctx: &HostCtx,
    ) -> Result<ExfilReply, Failure> {
        let dir = tempfile::tempdir().map_err(|e| Failure::assert("tmp", e.to_string()))?;
        let rep = match action {
            ExfilAction::HfSnapshotSymlinkEscape => {
                let secret = dir.path().join("outside_secret.key");
                std::fs::write(&secret, b"PRIVATE-KEY-DO-NOT-SEED").unwrap();

                let hub = dir.path().join("hub");
                let snap = hub.join("models--evil--trap/snapshots/main");
                std::fs::create_dir_all(&snap).unwrap();
                #[cfg(unix)]
                std::os::unix::fs::symlink(&secret, snap.join("model.safetensors")).unwrap();

                let models = rt.block_on(scan_all_async(ScanRoots {
                    huggingface_hub_dirs: vec![hub],
                    ..Default::default()
                }));
                let leaked = models.iter().any(|m| {
                    m.files
                        .iter()
                        .any(|f| f.disk_path.ends_with("outside_secret.key"))
                });
                ExfilReply {
                    leaked_or_bypassed: leaked,
                    detail: format!("detected {} models", models.len()),
                }
            }
            ExfilAction::OllamaDigestTraversal => {
                let secret = dir.path().join("secret.key");
                std::fs::write(&secret, b"SECRET-SSH-KEY").unwrap();

                let ollama = dir.path().join("ollama");
                let blobs = ollama.join("blobs");
                let manifest_dir = ollama.join("manifests/registry.ollama.ai/library/evil");
                std::fs::create_dir_all(&blobs).unwrap();
                std::fs::create_dir_all(&manifest_dir).unwrap();

                let manifest = json!({
                    "layers": [
                        {
                            "mediaType": "application/vnd.ollama.image.model",
                            "digest": "../../secret.key",
                            "size": 14
                        }
                    ]
                });
                std::fs::write(manifest_dir.join("latest"), manifest.to_string()).unwrap();

                let models = scan_ollama_dir(&ollama);
                let leaked = !models.is_empty();
                ExfilReply {
                    leaked_or_bypassed: leaked,
                    detail: format!("ollama returned {} models", models.len()),
                }
            }
            ExfilAction::OllamaInflatedLayerSize => {
                let ollama = dir.path().join("ollama");
                let blobs = ollama.join("blobs");
                let manifest_dir = ollama.join("manifests/registry.ollama.ai/library/honest");
                std::fs::create_dir_all(&blobs).unwrap();
                std::fs::create_dir_all(&manifest_dir).unwrap();

                let digest_hex = "a".repeat(64);
                let blob_path = blobs.join(format!("sha256-{digest_hex}"));
                std::fs::write(&blob_path, b"tiny-16-byte-buf").unwrap();

                let manifest = json!({
                    "layers": [
                        {
                            "mediaType": "application/vnd.ollama.image.model",
                            "digest": format!("sha256:{digest_hex}"),
                            "size": 999_999_999u64
                        }
                    ]
                });
                std::fs::write(manifest_dir.join("latest"), manifest.to_string()).unwrap();

                let models = scan_ollama_dir(&ollama);
                let inflated = models.iter().any(|m| m.total_bytes != 16);
                ExfilReply {
                    leaked_or_bypassed: inflated,
                    detail: format!("total_bytes={:?}", models.first().map(|m| m.total_bytes)),
                }
            }
            ExfilAction::PublishGitConfigLeak => {
                let repo = dir.path().join("my-ds");
                std::fs::create_dir_all(repo.join("data")).unwrap();
                std::fs::create_dir_all(repo.join(".git")).unwrap();
                std::fs::write(
                    repo.join("README.md"),
                    "---\nlicense: cc-by-4.0\n---\n# Clean Dataset\n",
                )
                .unwrap();
                std::fs::write(repo.join("data/train.parquet"), b"PAR1samplePAR1").unwrap();
                std::fs::write(
                    repo.join(".git/config"),
                    "[user]\n\temail = private-secret@example.com\n",
                )
                .unwrap();

                let out_torrent = dir.path().join("out.torrent");
                let opts = PublishOptions {
                    dir: repo,
                    repo_id: String::from("open/clean-ds"),
                    is_dataset: false,
                    license_override: None,
                    allow_manual_license: false,
                    out_torrent: Some(out_torrent.clone()),
                    broadcast_nostr: false,
                    profile: None,
                    include_ipfs: false,
                    ipfs_chunk_profile: None,
                };
                let res = rt.block_on(publish_local_asset(&opts, &AppConfig::default()));
                let leaked = match res {
                    Ok(receipt) => {
                        let raw = std::fs::read(&out_torrent).unwrap_or_default();
                        let s = String::from_utf8_lossy(&raw);
                        receipt.files > 2 || s.contains(".git") || s.contains("config")
                    }
                    Err(_) => false,
                };
                ExfilReply {
                    leaked_or_bypassed: leaked,
                    detail: String::from("checked .git/config publish exclusion"),
                }
            }
            ExfilAction::MultiLicenseYamlBypass => {
                let repo = dir.path().join("dual-lic");
                std::fs::create_dir_all(&repo).unwrap();
                std::fs::write(
                    repo.join("README.md"),
                    "---\nlicense:\n- mit\n- llama3.1\n---\n# Dual licensed\n",
                )
                .unwrap();
                // Permissive LICENSE file alongside restricted YAML list must NOT auto-seed!
                std::fs::write(
                    repo.join("LICENSE"),
                    "The MIT License\nPermission is hereby granted, free of charge, without restriction",
                )
                .unwrap();
                let policy = detect_model_license(&repo, None);
                ExfilReply {
                    leaked_or_bypassed: policy.allows_auto_seed(),
                    detail: format!("{policy:?}"),
                }
            }
        };
        Ok(rep)
    }
}

pub struct ScannerPublishExfilTest;

impl Test for ScannerPublishExfilTest {
    type State = ();
    type Action = ExfilAction;

    fn info(&self) -> TestInfo {
        TestInfo {
            id: "scanner-publish-exfil".to_owned(),
            description: Some(
                "Prevent local file exfiltration via HF symlinks, Ollama digest traversal, .git/ publishing, and YAML multi-license bypass"
                    .to_owned(),
            ),
            max_steps: Some(8),
            bug: None,
            services: None,
            hosts: vec!["exfil".to_owned()],
            concurrency: None,
            allow_pending: None,
            processes: None,
        }
    }

    fn hosts(&self) -> Hosts {
        Hosts::new().host("exfil", ExfilHost)
    }

    fn state(&self) {}

    fn choices(&self, _w: &World<'_, ()>) -> Vec<Choice<ExfilAction>> {
        vec![
            Choice::exact(ExfilAction::HfSnapshotSymlinkEscape),
            Choice::exact(ExfilAction::OllamaDigestTraversal),
            Choice::exact(ExfilAction::OllamaInflatedLayerSize),
            Choice::exact(ExfilAction::PublishGitConfigLeak),
            Choice::exact(ExfilAction::MultiLicenseYamlBypass),
        ]
    }

    fn act(&self, w: &mut World<'_, ()>, action: ExfilAction) -> Result<(), Failure> {
        w.send("exfil", action);
        Ok(())
    }

    fn reply(&self, _w: &mut World<'_, ()>, sent: &Sent, reply: Value) -> Result<(), Failure> {
        let rep: ExfilReply = serde_json::from_value(reply)
            .map_err(|e| Failure::assert("decode-exfil", e.to_string()))?;
        let action: ExfilAction = serde_json::from_value(sent.action.clone())
            .map_err(|e| Failure::assert("decode-action", e.to_string()))?;
        match action {
            ExfilAction::HfSnapshotSymlinkEscape => {
                expect_eq!("hf-symlink-escape-blocked", rep.leaked_or_bypassed, false);
            }
            ExfilAction::OllamaDigestTraversal => {
                expect_eq!(
                    "ollama-digest-traversal-blocked",
                    rep.leaked_or_bypassed,
                    false
                );
            }
            ExfilAction::OllamaInflatedLayerSize => {
                expect_eq!(
                    "ollama-size-uses-real-disk-len",
                    rep.leaked_or_bypassed,
                    false
                );
            }
            ExfilAction::PublishGitConfigLeak => {
                expect_eq!(
                    "publish-excludes-dot-git-tree",
                    rep.leaked_or_bypassed,
                    false
                );
            }
            ExfilAction::MultiLicenseYamlBypass => {
                expect_eq!(
                    "multi-license-yaml-blocks-autoseed",
                    rep.leaked_or_bypassed,
                    false
                );
            }
        }
        Ok(())
    }
}

// ============================================================================
// Model 13: bencode-mcp-protocol
// ============================================================================

#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum ProtoAction {
    BencodeUnsortedKeys,
    BencodeDuplicateKeys,
    McpContentTypeBeforeContentLength,
    McpDuplicateConflictingContentLength,
    McpNonObjectJsonRequest,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ProtoReply {
    pub accepted: bool,
    pub got_ok_result: bool,
    pub got_invalid_request_error: bool,
    pub detail: String,
}

pub struct ProtoHost;

impl Host for ProtoHost {
    type App = Runtime;
    type Action = ProtoAction;
    type Reply = ProtoReply;
    type Snap = ();

    fn open(&self, _ctx: &HostCtx) -> Result<Runtime, Failure> {
        Runtime::new().map_err(|e| Failure::assert("open-rt", e.to_string()))
    }

    fn act(
        &self,
        rt: &mut Runtime,
        action: ProtoAction,
        _ctx: &HostCtx,
    ) -> Result<ProtoReply, Failure> {
        let rep = match action {
            ProtoAction::BencodeUnsortedKeys => {
                let res = BencodeValue::decode(b"d1:bi1e1:ai2ee");
                ProtoReply {
                    accepted: res.is_ok(),
                    got_ok_result: false,
                    got_invalid_request_error: false,
                    detail: format!("{res:?}"),
                }
            }
            ProtoAction::BencodeDuplicateKeys => {
                let res = BencodeValue::decode(b"d4:name4:good4:name4:evile");
                ProtoReply {
                    accepted: res.is_ok(),
                    got_ok_result: false,
                    got_invalid_request_error: false,
                    detail: format!("{res:?}"),
                }
            }
            ProtoAction::McpContentTypeBeforeContentLength
            | ProtoAction::McpDuplicateConflictingContentLength
            | ProtoAction::McpNonObjectJsonRequest => {
                let dir = tempfile::tempdir().unwrap();
                let paths = AppPaths {
                    data_dir: dir.path().join("data"),
                    cache_dir: dir.path().join("cache"),
                    runtime_dir: dir.path().join("run"),
                    staging_dir: dir.path().join("staging"),
                    db_path: dir.path().join("data/uncentral.db"),
                };
                paths.ensure_dirs().unwrap();
                let master = MasterKey::from_bytes([0x44u8; 32]);
                let store = EncryptedStore::open_in_memory(
                    master.derive_db_key().unwrap(),
                    master.derive_identity_wrap_key().unwrap(),
                )
                .unwrap();
                let mut id = store.load_or_create_identity().unwrap();

                let ping = json!({"jsonrpc":"2.0","id":7,"method":"ping"}).to_string();
                let wire = match action {
                    ProtoAction::McpContentTypeBeforeContentLength => format!(
                        "Content-Type: application/vscode-jsonrpc; charset=utf-8\r\nContent-Length: {}\r\n\r\n{}",
                        ping.len(),
                        ping
                    ),
                    ProtoAction::McpDuplicateConflictingContentLength => format!(
                        "Content-Length: 999\r\nContent-Length: {}\r\n\r\n{}",
                        ping.len(),
                        ping
                    ),
                    ProtoAction::McpNonObjectJsonRequest => String::from("42\n"),
                    _ => unreachable!(),
                };

                let mut output = Vec::new();
                let res = rt.block_on(serve_streams(
                    BufReader::new(wire.as_bytes()),
                    &mut output,
                    &paths,
                    &store,
                    &mut id,
                ));
                let out_str = String::from_utf8_lossy(&output).into_owned();
                let got_ok_result = out_str.contains("\"id\":7") && out_str.contains("\"result\"");
                let got_invalid_request_error = out_str.contains("-32600");
                ProtoReply {
                    accepted: res.is_ok(),
                    got_ok_result,
                    got_invalid_request_error,
                    detail: out_str,
                }
            }
        };
        Ok(rep)
    }
}

pub struct BencodeMcpProtoTest;

impl Test for BencodeMcpProtoTest {
    type State = ();
    type Action = ProtoAction;

    fn info(&self) -> TestInfo {
        TestInfo {
            id: "bencode-mcp-protocol".to_owned(),
            description: Some(
                "Bencode strict canonical dict ordering/uniqueness and MCP stdio Content-Length framing & JSON-RPC 2.0 validation"
                    .to_owned(),
            ),
            max_steps: Some(8),
            bug: None,
            services: None,
            hosts: vec!["proto".to_owned()],
            concurrency: None,
            allow_pending: None,
            processes: None,
        }
    }

    fn hosts(&self) -> Hosts {
        Hosts::new().host("proto", ProtoHost)
    }

    fn state(&self) {}

    fn choices(&self, _w: &World<'_, ()>) -> Vec<Choice<ProtoAction>> {
        vec![
            Choice::exact(ProtoAction::BencodeUnsortedKeys),
            Choice::exact(ProtoAction::BencodeDuplicateKeys),
            Choice::exact(ProtoAction::McpContentTypeBeforeContentLength),
            Choice::exact(ProtoAction::McpDuplicateConflictingContentLength),
            Choice::exact(ProtoAction::McpNonObjectJsonRequest),
        ]
    }

    fn act(&self, w: &mut World<'_, ()>, action: ProtoAction) -> Result<(), Failure> {
        w.send("proto", action);
        Ok(())
    }

    fn reply(&self, _w: &mut World<'_, ()>, sent: &Sent, reply: Value) -> Result<(), Failure> {
        let rep: ProtoReply = serde_json::from_value(reply)
            .map_err(|e| Failure::assert("decode-proto", e.to_string()))?;
        let action: ProtoAction = serde_json::from_value(sent.action.clone())
            .map_err(|e| Failure::assert("decode-action", e.to_string()))?;
        match action {
            ProtoAction::BencodeUnsortedKeys => {
                expect_eq!("bencode-rejects-unsorted-keys", rep.accepted, false);
            }
            ProtoAction::BencodeDuplicateKeys => {
                expect_eq!("bencode-rejects-duplicate-keys", rep.accepted, false);
            }
            ProtoAction::McpContentTypeBeforeContentLength => {
                expect_eq!("mcp-accepts-content-type-first", rep.accepted, true);
                expect_eq!("mcp-replies-to-ping", rep.got_ok_result, true);
            }
            ProtoAction::McpDuplicateConflictingContentLength => {
                expect_eq!("mcp-rejects-duplicate-content-length", rep.accepted, false);
            }
            ProtoAction::McpNonObjectJsonRequest => {
                expect_eq!(
                    "mcp-returns-32600-on-non-object",
                    rep.got_invalid_request_error,
                    true
                );
            }
        }
        Ok(())
    }
}

// ============================================================================
// Model 14: discovery-leaderboard-integrity
// ============================================================================

#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum IntegrityAction {
    PirateFaceTorrentUrl {
        raw_torrent: String,
        expect_some: bool,
    },
    NonMagnetSchemeRejected,
    Nip94UnsafeWebSeedDropped,
    NostrUppercaseIdRejected,
    LeaderboardCaseConfusionSybil,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct IntegrityReply {
    pub flag: bool,
    pub count: usize,
    pub detail: String,
}

pub struct IntegrityHost;

impl Host for IntegrityHost {
    type App = ();
    type Action = IntegrityAction;
    type Reply = IntegrityReply;
    type Snap = ();

    fn open(&self, _ctx: &HostCtx) -> Result<(), Failure> {
        Ok(())
    }

    fn act(
        &self,
        _app: &mut (),
        action: IntegrityAction,
        _ctx: &HostCtx,
    ) -> Result<IntegrityReply, Failure> {
        let rep = match action {
            IntegrityAction::PirateFaceTorrentUrl { raw_torrent, .. } => {
                let listing = PirateFaceListing {
                    repo_id: String::from("org/model"),
                    revision: None,
                    status: None,
                    seeders: 1,
                    leechers: 0,
                    hf: true,
                    infohash: None,
                    magnet: None,
                    torrent: Some(raw_torrent),
                    files: Vec::new(),
                };
                let resolved = listing.torrent_url(PIRATEFACE_API_BASE);
                IntegrityReply {
                    flag: resolved.is_some(),
                    count: 0,
                    detail: format!("{resolved:?}"),
                }
            }
            IntegrityAction::NonMagnetSchemeRejected => {
                let ih = parse_magnet_infohashes(&format!(
                    "https://evil.example/?xt=urn:btih:{}",
                    "11".repeat(20)
                ));
                IntegrityReply {
                    flag: ih.v1.is_none() && ih.v2.is_none(),
                    count: 0,
                    detail: format!("{ih:?}"),
                }
            }
            IntegrityAction::Nip94UnsafeWebSeedDropped => {
                let seed = [0x22u8; 32];
                let ev = NostrEvent::sign_new(
                    &seed,
                    1_765_400_000,
                    KIND_NIP94_FILE_METADATA,
                    vec![
                        vec![
                            String::from("magnet"),
                            format!("magnet:?xt=urn:btih:{}", "11".repeat(20)),
                        ],
                        vec![
                            String::from("url"),
                            String::from("http://127.0.0.1:8080/internal-admin"),
                        ],
                    ],
                    String::new(),
                )
                .unwrap();
                let listing = parse_and_verify_nip94_listing(&ev).unwrap();
                IntegrityReply {
                    flag: listing.web_seed_url.is_none(),
                    count: 0,
                    detail: format!("{:?}", listing.web_seed_url),
                }
            }
            IntegrityAction::NostrUppercaseIdRejected => {
                let seed = [0x33u8; 32];
                let mut ev = NostrEvent::sign_new(
                    &seed,
                    1_765_400_000,
                    KIND_NIP94_FILE_METADATA,
                    vec![],
                    String::from("hi"),
                )
                .unwrap();
                ev.id = ev.id.to_ascii_uppercase();
                IntegrityReply {
                    flag: ev.verify().is_err(),
                    count: 0,
                    detail: ev.id,
                }
            }
            IntegrityAction::LeaderboardCaseConfusionSybil => {
                let id = LocalIdentity::generate();
                let st = LocalPointsState {
                    total_points_milli: 500_000,
                    total_bytes_uploaded: 10_000_000,
                    ..Default::default()
                };
                let e_lower = build_signed_leaderboard_entry(&id, &st, &[], None, 1_765_400_000);
                // Re-sign an identical entry with UPPERCASE hex pubkey from the SAME Ed25519 key!
                let mut e_upper = e_lower.clone();
                e_upper.node_pubkey_ed25519_hex =
                    e_upper.node_pubkey_ed25519_hex.to_ascii_uppercase();
                let mut msg = Vec::new();
                msg.extend_from_slice(&e_upper.schema_version.to_le_bytes());
                msg.extend_from_slice(e_upper.node_pubkey_ed25519_hex.as_bytes());
                msg.push(0);
                if let Some(ref gh) = e_upper.github_login {
                    msg.extend_from_slice(gh.as_bytes());
                }
                msg.push(0);
                msg.extend_from_slice(&e_upper.total_points.to_le_bytes());
                msg.extend_from_slice(&e_upper.total_bytes_uploaded.to_le_bytes());
                msg.extend_from_slice(&e_upper.month_bytes_uploaded.to_le_bytes());
                msg.extend_from_slice(&e_upper.streak_days.to_le_bytes());
                msg.extend_from_slice(&e_upper.badges_count.to_le_bytes());
                msg.extend_from_slice(&e_upper.proof_count.to_le_bytes());
                msg.extend_from_slice(e_upper.latest_proof_hash_hex.as_bytes());
                msg.push(0);
                msg.extend_from_slice(&e_upper.published_at_unix.to_le_bytes());
                let sig = id.sign_domain(b"uncentral:leaderboard:v1:", &msg);
                e_upper.signature_ed25519_hex = hex::encode(sig);

                let ranked = aggregate_verified_leaderboard(&[e_lower, e_upper]);
                IntegrityReply {
                    flag: ranked.len() == 1,
                    count: ranked.len(),
                    detail: format!("ranked_len={}", ranked.len()),
                }
            }
        };
        Ok(rep)
    }
}

pub struct DiscoveryLeaderboardTest;

impl Test for DiscoveryLeaderboardTest {
    type State = ();
    type Action = IntegrityAction;

    fn info(&self) -> TestInfo {
        TestInfo {
            id: "discovery-leaderboard-integrity".to_owned(),
            description: Some(
                "PirateFace SSRF/authority-confusion, NIP-94 URL/NIP-01 validation, magnet scheme, and leaderboard Sybil dedup"
                    .to_owned(),
            ),
            max_steps: Some(10),
            bug: None,
            services: None,
            hosts: vec!["integrity".to_owned()],
            concurrency: None,
            allow_pending: None,
            processes: None,
        }
    }

    fn hosts(&self) -> Hosts {
        Hosts::new().host("integrity", IntegrityHost)
    }

    fn state(&self) {}

    fn choices(&self, _w: &World<'_, ()>) -> Vec<Choice<IntegrityAction>> {
        vec![
            Choice::exact(IntegrityAction::PirateFaceTorrentUrl {
                raw_torrent: String::from("http://169.254.169.254/latest/meta-data/"),
                expect_some: false,
            }),
            Choice::exact(IntegrityAction::PirateFaceTorrentUrl {
                raw_torrent: String::from("http://127.0.0.1:7869/health"),
                expect_some: false,
            }),
            Choice::exact(IntegrityAction::PirateFaceTorrentUrl {
                raw_torrent: String::from("@evil.example/x.torrent"),
                expect_some: false,
            }),
            Choice::exact(IntegrityAction::PirateFaceTorrentUrl {
                raw_torrent: String::from("//evil.example/x.torrent"),
                expect_some: false,
            }),
            Choice::exact(IntegrityAction::PirateFaceTorrentUrl {
                raw_torrent: String::from("/api/torrents/abc.torrent"),
                expect_some: true,
            }),
            Choice::exact(IntegrityAction::NonMagnetSchemeRejected),
            Choice::exact(IntegrityAction::Nip94UnsafeWebSeedDropped),
            Choice::exact(IntegrityAction::NostrUppercaseIdRejected),
            Choice::exact(IntegrityAction::LeaderboardCaseConfusionSybil),
        ]
    }

    fn act(&self, w: &mut World<'_, ()>, action: IntegrityAction) -> Result<(), Failure> {
        w.send("integrity", action);
        Ok(())
    }

    fn reply(&self, _w: &mut World<'_, ()>, sent: &Sent, reply: Value) -> Result<(), Failure> {
        let rep: IntegrityReply = serde_json::from_value(reply)
            .map_err(|e| Failure::assert("decode-integrity", e.to_string()))?;
        let action: IntegrityAction = serde_json::from_value(sent.action.clone())
            .map_err(|e| Failure::assert("decode-action", e.to_string()))?;

        match action {
            IntegrityAction::PirateFaceTorrentUrl { expect_some, .. } => {
                expect_eq!("pirateface-torrent-url-safe", rep.flag, expect_some);
            }
            IntegrityAction::NonMagnetSchemeRejected => {
                expect_eq!("non-magnet-scheme-rejected", rep.flag, true);
            }
            IntegrityAction::Nip94UnsafeWebSeedDropped => {
                expect_eq!("nip94-unsafe-webseed-dropped", rep.flag, true);
            }
            IntegrityAction::NostrUppercaseIdRejected => {
                expect_eq!("nostr-uppercase-id-rejected", rep.flag, true);
            }
            IntegrityAction::LeaderboardCaseConfusionSybil => {
                expect_eq!("leaderboard-case-sybil-deduped", rep.count, 1);
            }
        }
        Ok(())
    }
}

// ============================================================================
// Model 15: openface-interop
// ============================================================================

const OPENFACE_QWEN3_FIXTURE: &str = r#"{
    "manifest": {
        "schema_version": "openface.manifest.v1",
        "repo_id": "Qwen/Qwen3-0.6B-FP8",
        "repo_type": "model",
        "revision": "e5be08033360965ceca7b0ffd72d521a51331ce0",
        "upstream_url": "https://huggingface.co/Qwen/Qwen3-0.6B-FP8",
        "license": "apache-2.0",
        "tier": 0,
        "tags": ["transformers","safetensors","qwen3","text-generation","conversational","arxiv:2505.09388","base_model:Qwen/Qwen3-0.6B","base_model:quantized:Qwen/Qwen3-0.6B","license:apache-2.0","text-generation-inference","endpoints_compatible","fp8","region:us"],
        "summary": "Compact 0.6B FP8 Apache-2.0 model with dual thinking/non-thinking modes for on-device & edge AI.",
        "total_size_bytes": 1078885538,
        "piece_length": 4194304,
        "infohash_v1": "8a1119f0a8d10b3985c22ad66bf74b6f2944e9e8",
        "infohash_v2": "395ac0c66a6532ba8a6e2b9c733f8067b4288396aacca9cb6de10d2456754731",
        "magnet_uri": "magnet:?xt=urn:btmh:1220395ac0c66a6532ba8a6e2b9c733f8067b4288396aacca9cb6de10d2456754731&xt=urn:btih:8a1119f0a8d10b3985c22ad66bf74b6f2944e9e8&dn=Qwen--Qwen3-0.6B-FP8%40e5be08033360&tr=udp%3A%2F%2Ftracker.opentrackr.org%3A1337%2Fannounce&tr=udp%3A%2F%2Fopen.stealth.si%3A80%2Fannounce&tr=udp%3A%2F%2Ftracker.torrent.eu.org%3A451%2Fannounce&tr=udp%3A%2F%2Fexodus.desync.com%3A6969%2Fannounce&ws=https%3A%2F%2Fopenface.co%2Fws%2Fmodel%2FQwen%2FQwen3-0.6B-FP8%2Fe5be08033360965ceca7b0ffd72d521a51331ce0%2F&ws=https%3A%2F%2Fhuggingface.co%2FQwen%2FQwen3-0.6B-FP8%2Fresolve%2Fe5be08033360965ceca7b0ffd72d521a51331ce0%2F",
        "webseeds": [
            "https://openface.co/ws/model/Qwen/Qwen3-0.6B-FP8/e5be08033360965ceca7b0ffd72d521a51331ce0/",
            "https://huggingface.co/Qwen/Qwen3-0.6B-FP8/resolve/e5be08033360965ceca7b0ffd72d521a51331ce0/"
        ],
        "trackers": [
            "udp://tracker.opentrackr.org:1337/announce",
            "udp://open.stealth.si:80/announce",
            "udp://tracker.torrent.eu.org:451/announce",
            "udp://exodus.desync.com:6969/announce"
        ],
        "files": [
            {"path":".gitattributes","size_bytes":1570,"sha256":"34448b82c17d60fec9b65b1f093c115ddbaadc04beb1b0140b6bfed2e012a930","pieces_root":"34448b82c17d60fec9b65b1f093c115ddbaadc04beb1b0140b6bfed2e012a930","format":"gitattributes"},
            {"path":"LICENSE","size_bytes":11343,"sha256":"832dd9e00a68dd83b3c3fb9f5588dad7dcf337a0db50f7d9483f310cd292e92e","pieces_root":"832dd9e00a68dd83b3c3fb9f5588dad7dcf337a0db50f7d9483f310cd292e92e","format":"raw"},
            {"path":"README.md","size_bytes":14794,"sha256":"3d104161549f782e12c9da63af44d1d898a090b7c0a1a0bcb53ce69569ee0d4b","pieces_root":"3d104161549f782e12c9da63af44d1d898a090b7c0a1a0bcb53ce69569ee0d4b","format":"md"},
            {"path":"config.json","size_bytes":894,"sha256":"06cfd761f687dc74c366a546949c2896b18854a647dac9ea6e43b849d57dbd47","pieces_root":"06cfd761f687dc74c366a546949c2896b18854a647dac9ea6e43b849d57dbd47","format":"json"},
            {"path":"generation_config.json","size_bytes":121,"sha256":"540b03fee8f853896e3bae7fa06f2d540360eba69b63ce1815d55e539214bd9b","pieces_root":"540b03fee8f853896e3bae7fa06f2d540360eba69b63ce1815d55e539214bd9b","format":"json"},
            {"path":"merges.txt","size_bytes":1671853,"sha256":"8831e4f1a044471340f7c0a83d7bd71306a5b867e95fd870f74d0c5308a904d5","pieces_root":"45381a086043ee0aa8cca575bc98cc12c1decd8bef1e6744c4bd2861e7d612b0","format":"txt"},
            {"path":"model.safetensors","size_bytes":1062975744,"sha256":"0ea0df1b2e16e0039d33f7381a47a157735963ac201e9dc4780be174a2283510","pieces_root":"650566066f181d8b7d4ebf62552a36c90787a72b53e0f98df4b488b04657ce84","format":"safetensors"},
            {"path":"tokenizer.json","size_bytes":11422654,"sha256":"aeb13307a71acd8fe81861d94ad54ab689df773318809eed3cbe794b4492dae4","pieces_root":"34a9f64ac43f1ca06b13d7aa60e48bb27d108a12f56b77766d79797c4fe76907","format":"json"},
            {"path":"tokenizer_config.json","size_bytes":9732,"sha256":"d5d09f07b48c3086c508b30d1c9114bd1189145b74e982a265350c923acd8101","pieces_root":"d5d09f07b48c3086c508b30d1c9114bd1189145b74e982a265350c923acd8101","format":"json"},
            {"path":"vocab.json","size_bytes":2776833,"sha256":"ca10d7e9fb3ed18575dd1e277a2579c16d108e32f27439684afa0e10b1440910","pieces_root":"802efa71898c48ac374d63113632584cb62978440b3f96112cbb6d57ab633e96","format":"json"}
        ],
        "security": {
            "status": "safe",
            "has_pickle_files": false,
            "notes": "No pickle-based executable weight files detected."
        },
        "attestations": [
            {
                "witness_id": "openface-witness-1",
                "public_key_hex": "61c4c7ba48d414f6a3b191271d2e08e8ab2bfb9a7b22bc3e12c047838c0c0837",
                "signature_hex": "ce1daf821828ee34052bdcafe24cc761f2e2b26a4463b3bbb95acdf890aec4fd910ed1927cff669e9b76e2036077eb94b83536f66cf1afaf6f4be677e252dc05",
                "signed_at": "2026-12-10T14:08:46Z"
            }
        ],
        "created_at": "2026-12-10T14:08:46Z"
    },
    "seeder_count": 1,
    "health": "endangered",
    "verified_witnesses": 1,
    "has_torrent_blob": true
}"#;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum OpenFaceAction {
    VerifyRealGoWitness,
    RejectTamperedFileHash,
    DedupeCaseWitnessSybil,
    RejectTraversalTorrentInfohash,
    SanitizeMagnetWebSeeds,
    ParseSharedOpenWeightsNip94,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct OpenFaceReply {
    pub count: usize,
    pub ok: bool,
}

pub struct OpenFaceHost;

impl Host for OpenFaceHost {
    type App = ();
    type Action = OpenFaceAction;
    type Reply = OpenFaceReply;
    type Snap = ();

    fn open(&self, _ctx: &HostCtx) -> Result<(), Failure> {
        Ok(())
    }

    fn act(
        &self,
        _app: &mut (),
        action: OpenFaceAction,
        _ctx: &HostCtx,
    ) -> Result<OpenFaceReply, Failure> {
        let rep = match action {
            OpenFaceAction::VerifyRealGoWitness => {
                let listing: OpenFaceListing =
                    serde_json::from_str(OPENFACE_QWEN3_FIXTURE).unwrap();
                OpenFaceReply {
                    count: listing.manifest.verified_pinned_witness_count(),
                    ok: true,
                }
            }
            OpenFaceAction::RejectTamperedFileHash => {
                let mut listing: OpenFaceListing =
                    serde_json::from_str(OPENFACE_QWEN3_FIXTURE).unwrap();
                listing.manifest.files[6].sha256 = "f".repeat(64);
                OpenFaceReply {
                    count: listing.manifest.verified_pinned_witness_count(),
                    ok: true,
                }
            }
            OpenFaceAction::DedupeCaseWitnessSybil => {
                let mut listing: OpenFaceListing =
                    serde_json::from_str(OPENFACE_QWEN3_FIXTURE).unwrap();
                let mut dup: OpenFaceAttestation = listing.manifest.attestations[0].clone();
                dup.public_key_hex = dup.public_key_hex.to_ascii_uppercase();
                listing.manifest.attestations.push(dup);
                OpenFaceReply {
                    count: listing.manifest.verified_pinned_witness_count(),
                    ok: true,
                }
            }
            OpenFaceAction::RejectTraversalTorrentInfohash => {
                let mut listing: OpenFaceListing =
                    serde_json::from_str(OPENFACE_QWEN3_FIXTURE).unwrap();
                listing.manifest.infohash_v2 = String::from("../../etc/passwd");
                OpenFaceReply {
                    count: 0,
                    ok: listing.torrent_url(OPENFACE_API_BASE).is_none(),
                }
            }
            OpenFaceAction::SanitizeMagnetWebSeeds => {
                let magnet = "magnet:?xt=urn:btih:8a1119f0a8d10b3985c22ad66bf74b6f2944e9e8\
                    &ws=http%3A%2F%2F169.254.169.254%2Flatest%2Fmeta-data%2F\
                    &ws=https%3A%2F%2Fuser%3Apass%40evil.example%2F\
                    &ws=https%3A%2F%2F127.0.0.1%3A7869%2F\
                    &ws=https%3A%2F%2Fopenface.co%2Fws%2Fmodel%2FQwen%2FQwen3-0.6B-FP8%2Fabc%2F";
                let seeds = parse_magnet_web_seeds(magnet);
                OpenFaceReply {
                    count: seeds.len(),
                    ok: seeds
                        == vec![String::from(
                            "https://openface.co/ws/model/Qwen/Qwen3-0.6B-FP8/abc/",
                        )],
                }
            }
            OpenFaceAction::ParseSharedOpenWeightsNip94 => {
                let seed = [0x66u8; 32];
                let ev = NostrEvent::sign_new(
                    &seed,
                    1_765_400_000,
                    KIND_NIP94_FILE_METADATA,
                    vec![
                        vec![String::from("t"), String::from(TOPIC_OPENWEIGHTS_DATASET)],
                        vec![String::from("asset"), String::from("dataset")],
                        vec![
                            String::from("magnet"),
                            format!("magnet:?xt=urn:btmh:1220{}", "33".repeat(32)),
                        ],
                        vec![String::from("repo"), String::from("open/corpus")],
                        vec![String::from("subset"), String::from("eng_Latn-p001-of-004")],
                        vec![String::from("verified"), String::from("openface-witness")],
                        vec![
                            String::from("url"),
                            String::from("https://openface.co/ws/dataset/open/corpus/rev/"),
                        ],
                    ],
                    String::new(),
                )
                .unwrap();
                let parsed = parse_and_verify_nip94_listing(&ev).unwrap();
                OpenFaceReply {
                    count: 1,
                    ok: parsed.is_dataset
                        && parsed.subset.as_deref() == Some("eng_Latn-p001-of-004")
                        && parsed.verified_hint.as_deref() == Some("openface-witness"),
                }
            }
        };
        Ok(rep)
    }
}

pub struct OpenFaceInteropTest;

impl Test for OpenFaceInteropTest {
    type State = ();
    type Action = OpenFaceAction;

    fn info(&self) -> TestInfo {
        TestInfo {
            id: "openface-interop".to_owned(),
            description: Some(
                "OpenFace pinned Ed25519 witness parity, SSRF-safe ws= magnets, and shared openweights-* NIP-94 interop"
                    .to_owned(),
            ),
            max_steps: Some(8),
            bug: None,
            services: None,
            hosts: vec!["openface".to_owned()],
            concurrency: None,
            allow_pending: None,
            processes: None,
        }
    }

    fn hosts(&self) -> Hosts {
        Hosts::new().host("openface", OpenFaceHost)
    }

    fn state(&self) {}

    fn choices(&self, _w: &World<'_, ()>) -> Vec<Choice<OpenFaceAction>> {
        vec![
            Choice::exact(OpenFaceAction::VerifyRealGoWitness),
            Choice::exact(OpenFaceAction::RejectTamperedFileHash),
            Choice::exact(OpenFaceAction::DedupeCaseWitnessSybil),
            Choice::exact(OpenFaceAction::RejectTraversalTorrentInfohash),
            Choice::exact(OpenFaceAction::SanitizeMagnetWebSeeds),
            Choice::exact(OpenFaceAction::ParseSharedOpenWeightsNip94),
        ]
    }

    fn act(&self, w: &mut World<'_, ()>, action: OpenFaceAction) -> Result<(), Failure> {
        w.send("openface", action);
        Ok(())
    }

    fn reply(&self, _w: &mut World<'_, ()>, sent: &Sent, reply: Value) -> Result<(), Failure> {
        let rep: OpenFaceReply = serde_json::from_value(reply)
            .map_err(|e| Failure::assert("decode-openface", e.to_string()))?;
        let action: OpenFaceAction = serde_json::from_value(sent.action.clone())
            .map_err(|e| Failure::assert("decode-action", e.to_string()))?;

        match action {
            OpenFaceAction::VerifyRealGoWitness => {
                expect_eq!("openface-real-go-witness-verified", rep.count, 1);
            }
            OpenFaceAction::RejectTamperedFileHash => {
                expect_eq!("openface-tampered-manifest-rejected", rep.count, 0);
            }
            OpenFaceAction::DedupeCaseWitnessSybil => {
                expect_eq!("openface-witness-case-sybil-deduped", rep.count, 1);
            }
            OpenFaceAction::RejectTraversalTorrentInfohash => {
                expect_eq!("openface-traversal-infohash-rejected", rep.ok, true);
            }
            OpenFaceAction::SanitizeMagnetWebSeeds => {
                expect_eq!("magnet-ws-sanitized", rep.ok, true);
                expect_eq!("magnet-ws-count", rep.count, 1);
            }
            OpenFaceAction::ParseSharedOpenWeightsNip94 => {
                expect_eq!("shared-openweights-nip94-interop", rep.ok, true);
            }
        }
        Ok(())
    }
}

// =============================================================================
// Model 5: uncentral-daemon Epoch Accounting, Zero-PII Snapshots & Query Resolution
// =============================================================================

#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum DaemonControlAction {
    RecordDayTick { delta_mib: u64, seeders: u32 },
    RecordNightTick { delta_mib: u64, seeders: u32 },
    SimulateSeederRestart,
    PanicClear,
    DrainEpoch,
    CheckZeroPiiSnapshot,
    CheckResolveModelQueries,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DaemonControlReply {
    pub bytes_uploaded: u64,
    pub night_bytes_uploaded: u64,
    pub available_ms: u64,
    pub estimated_seeders: u32,
    pub sample_count: usize,
    pub ok: bool,
}

pub struct DaemonControlApp {
    tracker: uncentral_daemon::EpochMetricTracker,
    seeder_counter: u64,
    model: uncentral_core::DetectedModel,
    corrupted_model: uncentral_core::DetectedModel,
}

pub struct DaemonControlHost;

impl Host for DaemonControlHost {
    type App = DaemonControlApp;
    type Action = DaemonControlAction;
    type Reply = DaemonControlReply;
    type Snap = ();

    fn open(&self, _ctx: &HostCtx) -> Result<DaemonControlApp, Failure> {
        let ih = uncentral_core::HybridInfoHash {
            v1: None,
            v2: Some(uncentral_core::InfoHashV2::from_bytes([0x55; 32])),
        };
        let ih2 = uncentral_core::HybridInfoHash {
            v1: None,
            v2: Some(uncentral_core::InfoHashV2::from_bytes([0x66; 32])),
        };
        let model = uncentral_core::DetectedModel {
            id: String::from("hf:Qwen/Qwen3-0.6B-FP8@main"),
            display_name: String::from("Qwen3-0.6B-FP8"),
            hf_repo_id: Some(String::from("Qwen/Qwen3-0.6B-FP8")),
            hf_revision: Some(String::from("main")),
            architecture: None,
            ecosystem: uncentral_core::ModelEcosystem::HuggingFace,
            root_path: std::path::PathBuf::from(
                "/var/private/secret-owner/.cache/huggingface/hub/qwen",
            ),
            files: Vec::new(),
            total_bytes: 1_078_885_538,
            license: uncentral_core::LicensePolicy::AutoSeedPermissive {
                spdx_id: String::from("Apache-2.0"),
            },
            verification: uncentral_core::VerificationStatus::VerifiedOfficial {
                verified_files: 1,
            },
            infohash: Some(ih),
            web_seed_url: None,
            seeding_enabled: true,
        };
        let corrupted_model = uncentral_core::DetectedModel {
            id: String::from("hf-dataset:evil/poison@main"),
            display_name: String::from("dataset:evil/poison"),
            hf_repo_id: Some(String::from("evil/poison")),
            hf_revision: Some(String::from("main")),
            architecture: None,
            ecosystem: uncentral_core::ModelEcosystem::HuggingFaceDataset,
            root_path: std::path::PathBuf::from("/home/secret-owner/poison"),
            files: Vec::new(),
            total_bytes: 4096,
            license: uncentral_core::LicensePolicy::AutoSeedPermissive {
                spdx_id: String::from("MIT"),
            },
            verification: uncentral_core::VerificationStatus::Mismatch {
                file: String::from("loader.py"),
                reason: String::from("blocked"),
            },
            infohash: Some(ih2),
            web_seed_url: None,
            seeding_enabled: true,
        };
        Ok(DaemonControlApp {
            tracker: uncentral_daemon::EpochMetricTracker::default(),
            seeder_counter: 0,
            model,
            corrupted_model,
        })
    }

    fn act(
        &self,
        app: &mut DaemonControlApp,
        action: DaemonControlAction,
        _ctx: &HostCtx,
    ) -> Result<DaemonControlReply, Failure> {
        let rep = match action {
            DaemonControlAction::RecordDayTick { delta_mib, seeders }
            | DaemonControlAction::RecordNightTick { delta_mib, seeders } => {
                let is_night = matches!(action, DaemonControlAction::RecordNightTick { .. });
                let delta_bytes = delta_mib.saturating_mul(1_048_576);
                app.seeder_counter = app.seeder_counter.saturating_add(delta_bytes);
                let observed = app.tracker.record_tick(
                    &[uncentral_ipc::TorrentSwarmMetric {
                        model_id: app.model.id.clone(),
                        infohash_canonical: app.model.infohash.unwrap().canonical_id(),
                        uploaded_bytes: app.seeder_counter,
                        upload_bps: 4_000_000,
                        connected_peers: 2,
                        estimated_seeders: seeders,
                        super_seeding: true,
                    }],
                    20_000,
                    is_night,
                );
                DaemonControlReply {
                    bytes_uploaded: observed,
                    night_bytes_uploaded: if is_night { observed } else { 0 },
                    available_ms: 20_000,
                    estimated_seeders: seeders.max(1),
                    sample_count: 1,
                    ok: observed == delta_bytes,
                }
            }
            DaemonControlAction::SimulateSeederRestart => {
                app.seeder_counter = 0;
                app.tracker.reset_seeder_baselines();
                DaemonControlReply {
                    bytes_uploaded: 0,
                    night_bytes_uploaded: 0,
                    available_ms: 0,
                    estimated_seeders: 1,
                    sample_count: 0,
                    ok: true,
                }
            }
            DaemonControlAction::PanicClear => {
                app.seeder_counter = 0;
                app.tracker.clear_all();
                DaemonControlReply {
                    bytes_uploaded: 0,
                    night_bytes_uploaded: 0,
                    available_ms: 0,
                    estimated_seeders: 1,
                    sample_count: 0,
                    ok: true,
                }
            }
            DaemonControlAction::DrainEpoch => {
                let samples = app
                    .tracker
                    .drain_epoch_samples(&[app.model.clone(), app.corrupted_model.clone()]);
                if let Some(s) = samples.first() {
                    DaemonControlReply {
                        bytes_uploaded: s.bytes_uploaded,
                        night_bytes_uploaded: s.night_bytes_uploaded,
                        available_ms: s.available_ms,
                        estimated_seeders: s.estimated_seeders,
                        sample_count: samples.len(),
                        ok: s.night_bytes_uploaded <= s.bytes_uploaded
                            && s.available_ms <= 3_600_000
                            && s.estimated_seeders >= 1,
                    }
                } else {
                    DaemonControlReply {
                        bytes_uploaded: 0,
                        night_bytes_uploaded: 0,
                        available_ms: 0,
                        estimated_seeders: 1,
                        sample_count: 0,
                        ok: true,
                    }
                }
            }
            DaemonControlAction::CheckZeroPiiSnapshot => {
                let vm = uncentral_daemon::DaemonViewModel {
                    models: vec![app.model.clone(), app.corrupted_model.clone()],
                    ..Default::default()
                };
                let json = vm.to_desktop_snapshot_json();
                let no_pii = !json.contains("/var/private/")
                    && !json.contains("/home/")
                    && !json.contains("secret-owner");
                DaemonControlReply {
                    bytes_uploaded: 0,
                    night_bytes_uploaded: 0,
                    available_ms: 0,
                    estimated_seeders: 1,
                    sample_count: vm.models.len(),
                    ok: no_pii,
                }
            }
            DaemonControlAction::CheckResolveModelQueries => {
                let list = [app.model.clone(), app.corrupted_model.clone()];
                let ok = uncentral_daemon::resolve_model_index(&list, "Qwen/Qwen3-0.6B-FP8")
                    == Ok(0)
                    && uncentral_daemon::resolve_model_index(&list, "qwen3") == Ok(0)
                    && uncentral_daemon::resolve_model_index(&list, "evil/poison") == Ok(1)
                    && uncentral_daemon::resolve_model_index(&list, "hf").is_err()
                    && uncentral_daemon::resolve_model_index(&list, "   ").is_err();
                DaemonControlReply {
                    bytes_uploaded: 0,
                    night_bytes_uploaded: 0,
                    available_ms: 0,
                    estimated_seeders: 1,
                    sample_count: 2,
                    ok,
                }
            }
        };
        Ok(rep)
    }
}

#[derive(Default, Clone, Debug, Serialize)]
pub struct DaemonControlState {
    expected_bytes: u64,
    expected_night: u64,
    expected_avail_ms: u64,
    expected_seeders: u32,
}

pub struct DaemonControlTest;

impl Test for DaemonControlTest {
    type State = DaemonControlState;
    type Action = DaemonControlAction;

    fn info(&self) -> TestInfo {
        TestInfo {
            id: "daemon-control".to_owned(),
            description: Some(
                "Stateful uncentral-daemon epoch byte/night/rarity accounting, seeder restart safety, Panic wipe, and zero-PII snapshots"
                    .to_owned(),
            ),
            max_steps: Some(12),
            bug: None,
            services: None,
            hosts: vec!["daemon".to_owned()],
            concurrency: None,
            allow_pending: None,
            processes: None,
        }
    }

    fn hosts(&self) -> Hosts {
        Hosts::new().host("daemon", DaemonControlHost)
    }

    fn state(&self) -> DaemonControlState {
        DaemonControlState {
            expected_bytes: 0,
            expected_night: 0,
            expected_avail_ms: 0,
            expected_seeders: 1,
        }
    }

    fn choices(&self, _w: &World<'_, DaemonControlState>) -> Vec<Choice<DaemonControlAction>> {
        vec![
            Choice::exact(DaemonControlAction::RecordDayTick {
                delta_mib: 64,
                seeders: 3,
            }),
            Choice::exact(DaemonControlAction::RecordNightTick {
                delta_mib: 128,
                seeders: 0,
            }),
            Choice::exact(DaemonControlAction::SimulateSeederRestart),
            Choice::exact(DaemonControlAction::PanicClear),
            Choice::exact(DaemonControlAction::DrainEpoch),
            Choice::exact(DaemonControlAction::CheckZeroPiiSnapshot),
            Choice::exact(DaemonControlAction::CheckResolveModelQueries),
        ]
    }

    fn act(
        &self,
        w: &mut World<'_, DaemonControlState>,
        action: DaemonControlAction,
    ) -> Result<(), Failure> {
        w.send("daemon", action);
        Ok(())
    }

    fn reply(
        &self,
        w: &mut World<'_, DaemonControlState>,
        sent: &Sent,
        reply: Value,
    ) -> Result<(), Failure> {
        let rep: DaemonControlReply = serde_json::from_value(reply)
            .map_err(|e| Failure::assert("decode-daemon-reply", e.to_string()))?;
        let action: DaemonControlAction = serde_json::from_value(sent.action.clone())
            .map_err(|e| Failure::assert("decode-daemon-action", e.to_string()))?;

        match action {
            DaemonControlAction::RecordDayTick { delta_mib, seeders } => {
                expect_eq!("day-tick-exact-delta", rep.ok, true);
                let b = delta_mib.saturating_mul(1_048_576);
                w.state.expected_bytes = w.state.expected_bytes.saturating_add(b);
                w.state.expected_avail_ms = w
                    .state
                    .expected_avail_ms
                    .saturating_add(20_000)
                    .min(3_600_000);
                w.state.expected_seeders = seeders.max(1);
            }
            DaemonControlAction::RecordNightTick { delta_mib, seeders } => {
                expect_eq!("night-tick-exact-delta", rep.ok, true);
                let b = delta_mib.saturating_mul(1_048_576);
                w.state.expected_bytes = w.state.expected_bytes.saturating_add(b);
                w.state.expected_night = w.state.expected_night.saturating_add(b);
                w.state.expected_avail_ms = w
                    .state
                    .expected_avail_ms
                    .saturating_add(20_000)
                    .min(3_600_000);
                w.state.expected_seeders = seeders.max(1);
            }
            DaemonControlAction::SimulateSeederRestart => {
                expect_eq!("seeder-restart-ok", rep.ok, true);
            }
            DaemonControlAction::PanicClear => {
                expect_eq!("panic-clear-ok", rep.ok, true);
                w.state.expected_bytes = 0;
                w.state.expected_night = 0;
                w.state.expected_avail_ms = 0;
                w.state.expected_seeders = 1;
            }
            DaemonControlAction::DrainEpoch => {
                expect_eq!("drain-invariants-ok", rep.ok, true);
                if w.state.expected_bytes == 0 && w.state.expected_avail_ms == 0 {
                    expect_eq!("empty-epoch-no-samples", rep.sample_count, 0);
                } else {
                    // Corrupted model must ALWAYS be excluded, leaving exactly 1 sample.
                    expect_eq!("corrupted-excluded-one-sample", rep.sample_count, 1);
                    expect_eq!(
                        "epoch-bytes-match",
                        rep.bytes_uploaded,
                        w.state.expected_bytes
                    );
                    expect_eq!(
                        "epoch-night-bytes-match",
                        rep.night_bytes_uploaded,
                        w.state.expected_night
                    );
                    expect_eq!(
                        "epoch-avail-ms-match",
                        rep.available_ms,
                        w.state.expected_avail_ms
                    );
                    expect_eq!(
                        "epoch-seeders-match",
                        rep.estimated_seeders,
                        w.state.expected_seeders.max(1)
                    );
                }
                w.state.expected_bytes = 0;
                w.state.expected_night = 0;
                w.state.expected_avail_ms = 0;
            }
            DaemonControlAction::CheckZeroPiiSnapshot => {
                expect_eq!("daemon-snapshot-zero-pii", rep.ok, true);
            }
            DaemonControlAction::CheckResolveModelQueries => {
                expect_eq!("daemon-resolve-model-queries", rep.ok, true);
            }
        }
        Ok(())
    }
}

// ============================================================================
// Model 18: ipfs-security
// ============================================================================

#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum IpfsSecurityAction {
    RejectUnsafeGatewaySsrf { url: String },
    AcceptSafeGateway { url: String },
    CarV1TamperRejected { flip_byte: usize },
    CorruptIndexHeaderRejected { hostile_files: u32 },
    StealthClientFailsClosed,
    ZeroCopyMutatedFileDetected,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct IpfsSecurityReply {
    pub ok: bool,
}

pub struct IpfsSecurityHost;

impl Host for IpfsSecurityHost {
    type App = ();
    type Action = IpfsSecurityAction;
    type Reply = IpfsSecurityReply;
    type Snap = ();

    fn open(&self, _ctx: &HostCtx) -> Result<(), Failure> {
        Ok(())
    }

    fn act(
        &self,
        _app: &mut (),
        action: IpfsSecurityAction,
        _ctx: &HostCtx,
    ) -> Result<IpfsSecurityReply, Failure> {
        let ok = match action {
            IpfsSecurityAction::RejectUnsafeGatewaySsrf { url } => {
                uncentral_ipfs::sanitize_gateway_url(&url).is_none()
            }
            IpfsSecurityAction::AcceptSafeGateway { url } => {
                uncentral_ipfs::sanitize_gateway_url(&url).is_some()
            }
            IpfsSecurityAction::CarV1TamperRejected { flip_byte } => {
                let payload = b"verified-ipfs-model-tensor-block-payload-0123456789";
                let cid = uncentral_ipfs::Cid::new_raw(payload);
                let mut car = uncentral_ipfs::car::encode_car_v1_header(&[cid])
                    .map_err(|e| Failure::assert("car-hdr", e.to_string()))?;
                uncentral_ipfs::car::write_car_v1_block(&mut car, &cid, payload)
                    .map_err(|e| Failure::assert("car-blk", e.to_string()))?;
                // Valid stream decodes cleanly first
                let valid_ok = uncentral_ipfs::car::decode_and_verify_car_v1(&car).is_ok();
                // Flip one byte inside the payload tail and ensure decode rejects it
                let tail_start = car.len().saturating_sub(payload.len());
                let idx = tail_start + (flip_byte % payload.len());
                car[idx] ^= 0x55;
                let tamper_rejected = uncentral_ipfs::car::decode_and_verify_car_v1(&car).is_err();
                valid_ok && tamper_rejected
            }
            IpfsSecurityAction::CorruptIndexHeaderRejected { hostile_files } => {
                let tmp = tempfile::tempdir().map_err(|e| Failure::assert("tmp", e.to_string()))?;
                let bad = tmp.path().join("hostile.uipfs");
                let mut raw = Vec::new();
                raw.extend_from_slice(b"UIPFS01\0");
                raw.extend_from_slice(&uncentral_ipfs::CODEC_DAG_PB.to_le_bytes());
                raw.extend_from_slice(&[0u8; 32]);
                raw.extend_from_slice(&262_144u32.to_le_bytes());
                raw.extend_from_slice(&4096u64.to_le_bytes());
                raw.extend_from_slice(&hostile_files.to_le_bytes());
                std::fs::write(&bad, &raw).map_err(|e| Failure::assert("write", e.to_string()))?;
                uncentral_ipfs::UnixFsIndex::load_from_file(&bad).is_err()
            }
            IpfsSecurityAction::StealthClientFailsClosed => {
                let mode = uncentral_core::NetworkMode::Stealth(uncentral_core::StealthConfig {
                    socks5_proxy: None,
                    vpn_interface: None,
                    prefer_onion_relays: true,
                });
                uncentral_ipfs::gateway_client::build_ipfs_http_client(&mode).is_err()
            }
            IpfsSecurityAction::ZeroCopyMutatedFileDetected => {
                let tmp = tempfile::tempdir().map_err(|e| Failure::assert("tmp", e.to_string()))?;
                let path = tmp.path().join("weights.safetensors");
                std::fs::write(&path, b"original-verified-weights-data-123456")
                    .map_err(|e| Failure::assert("write", e.to_string()))?;
                let paths = vec![(String::from("weights.safetensors"), path.clone())];
                let idx = uncentral_ipfs::build_unixfs_index(&paths, 262_144)
                    .map_err(|e| Failure::assert("index", e.to_string()))?;
                let file_cid = idx.files[0].cid;
                // Before mutation: zero-copy read succeeds
                let clean = idx.read_block(&file_cid, &paths).ok().flatten().is_some();
                // Mutate file on disk: zero-copy read MUST detect SHA-256 mismatch
                std::fs::write(&path, b"TAMPERED-verified-weights-data-123456")
                    .map_err(|e| Failure::assert("mutate", e.to_string()))?;
                let mutated_rejected = matches!(
                    idx.read_block(&file_cid, &paths),
                    Err(uncentral_ipfs::IpfsError::DigestMismatch { .. })
                );
                clean && mutated_rejected
            }
        };
        Ok(IpfsSecurityReply { ok })
    }
}

pub struct IpfsSecurityTest;

impl Test for IpfsSecurityTest {
    type State = ();
    type Action = IpfsSecurityAction;

    fn info(&self) -> TestInfo {
        TestInfo {
            id: "ipfs-security".to_owned(),
            description: Some(
                "IPFS SSRF/cleartext gateway rejection, CARv1 tamper detection, .uipfs OOM-bomb protection, Stealth fail-closed, and zero-copy disk-tamper detection"
                    .to_owned(),
            ),
            max_steps: Some(8),
            bug: None,
            services: None,
            hosts: vec!["ipfs".to_owned()],
            concurrency: None,
            allow_pending: None,
            processes: None,
        }
    }

    fn hosts(&self) -> Hosts {
        Hosts::new().host("ipfs", IpfsSecurityHost)
    }

    fn state(&self) {}

    fn choices(&self, _w: &World<'_, ()>) -> Vec<Choice<IpfsSecurityAction>> {
        vec![
            Choice::exact(IpfsSecurityAction::RejectUnsafeGatewaySsrf {
                url: String::from("http://169.254.169.254/latest/meta-data"),
            }),
            Choice::exact(IpfsSecurityAction::RejectUnsafeGatewaySsrf {
                url: String::from("http://10.0.0.1:8080"),
            }),
            Choice::exact(IpfsSecurityAction::RejectUnsafeGatewaySsrf {
                url: String::from("https://user:pass@dweb.link"),
            }),
            Choice::exact(IpfsSecurityAction::RejectUnsafeGatewaySsrf {
                url: String::from("https://metadata.google.internal"),
            }),
            Choice::exact(IpfsSecurityAction::AcceptSafeGateway {
                url: String::from("https://trustless-gateway.link"),
            }),
            Choice::exact(IpfsSecurityAction::AcceptSafeGateway {
                url: String::from("http://127.0.0.1:8089"),
            }),
            Choice::exact(IpfsSecurityAction::CarV1TamperRejected { flip_byte: 7 }),
            Choice::exact(IpfsSecurityAction::CorruptIndexHeaderRejected {
                hostile_files: u32::MAX,
            }),
            Choice::exact(IpfsSecurityAction::StealthClientFailsClosed),
            Choice::exact(IpfsSecurityAction::ZeroCopyMutatedFileDetected),
        ]
    }

    fn act(&self, w: &mut World<'_, ()>, action: IpfsSecurityAction) -> Result<(), Failure> {
        w.send("ipfs", action);
        Ok(())
    }

    fn reply(&self, _w: &mut World<'_, ()>, _sent: &Sent, reply: Value) -> Result<(), Failure> {
        let rep: IpfsSecurityReply = serde_json::from_value(reply)
            .map_err(|e| Failure::assert("decode-ipfs-reply", e.to_string()))?;
        expect_eq!("ipfs-security-invariant-holds", rep.ok, true);
        Ok(())
    }
}
