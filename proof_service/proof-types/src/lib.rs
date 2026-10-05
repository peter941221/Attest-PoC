use serde::{Deserialize, Serialize};

pub const BUNDLE_VERSION: &str = "0.3.0";
pub const PROOF_SYSTEM: &str = "sp1";
pub const SP1_VERSION: &str = "6.8.1";

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct AuditInput {
    pub session_id: String,
    pub model_manifest_digest: String,
    pub runtime_manifest_digest: String,
    pub nonce: String,
    pub request_commitment: String,
    pub audit_digest: String,
    pub policy_version: String,
    pub issued_at: u64,
    pub expires_at: u64,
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
    pub audit_digest: String,
    pub policy_version: String,
    pub zero_persistent_disk_write: bool,
    pub zero_network_egress_violation: bool,
    pub no_sensitive_logging: bool,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct ProofBundle {
    pub bundle_version: String,
    pub proof_id: String,
    pub proof_system: String,
    pub proof_system_version: String,
    pub proof_status: String,
    pub proof_encoding: String,
    pub proof_bytes: String,
    pub public_values: String,
    pub guest_program_id: String,
    pub audit_digest: String,
    pub session_id: String,
    pub nonce: String,
    pub request_commitment: String,
    pub policy_version: String,
    pub model_manifest_digest: String,
    pub runtime_manifest_digest: String,
    pub issued_at: u64,
    pub expires_at: u64,
}
