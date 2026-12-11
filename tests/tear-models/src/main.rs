//! Tear model-based tests hunting concurrency, state, protocol, security, and atomicity bugs in Uncentral.

mod adaptive_model;
mod agent_model;
mod cache_writer_model;
mod deep_audit_model;
mod mirror_model;
mod p2p_model;
mod points_model;
mod security_model;
mod storage_model;
mod swarm_model;

use tear_host::{ErasedTest, serve_tests};

fn main() {
    let tests: Vec<Box<dyn ErasedTest>> = vec![
        Box::new(storage_model::StorageConcurrentTest),
        Box::new(agent_model::AgentSessionTest),
        Box::new(agent_model::AgentDeltaTest),
        Box::new(points_model::PointsEpochsTest),
        Box::new(points_model::PointsArchivistTest),
        Box::new(cache_writer_model::CacheWriterTest),
        Box::new(adaptive_model::AdaptiveBudgetTest),
        Box::new(security_model::SecurityBoundariesTest),
        Box::new(mirror_model::HfMirrorTest),
        Box::new(mirror_model::HfMirrorConcurrentTest),
        Box::new(p2p_model::P2pNatTest),
        Box::new(swarm_model::NativeSwarmTest),
        Box::new(deep_audit_model::ScannerPublishExfilTest),
        Box::new(deep_audit_model::BencodeMcpProtoTest),
        Box::new(deep_audit_model::DiscoveryLeaderboardTest),
        Box::new(deep_audit_model::OpenFaceInteropTest),
        Box::new(deep_audit_model::DaemonControlTest),
        Box::new(deep_audit_model::IpfsSecurityTest),
    ];
    if let Err(err) = serve_tests(tests) {
        eprintln!("uncentral-tear-models host error: {err}");
        std::process::exit(1);
    }
}
