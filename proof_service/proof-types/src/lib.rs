use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct AuditInput {
    pub session_id: String,
    pub model_manifest_digest: String,
    pub runtime_manifest_digest: String,
    pub nonce: String,
    pub request_commitment: String,
    pub policy_version: String,
    pub persistent_disk_writes: u64,
    pub network_egress_total: u64,
    pub network_egress_allowed: u64,
    pub network_egress_violations: u64,
    pub request_body_logged: bool,
    pub response_body_logged: bool,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct PublicCommitment {
    pub session_id: String,
    pub model_manifest_digest: String,
    pub runtime_manifest_digest: String,
    pub nonce: String,
    pub request_commitment: String,
    pub policy_version: String,
    pub zero_persistent_disk_write: bool,
    pub zero_network_egress_violation: bool,
    pub no_sensitive_logging: bool,
}
