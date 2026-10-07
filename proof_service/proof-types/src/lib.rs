use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

pub const BUNDLE_VERSION: &str = "0.5.0";
pub const MAX_PROOF_TTL_SECONDS: u64 = 300;
pub const PROOF_SYSTEM: &str = "sp1";
pub const SP1_VERSION: &str = "6.8.1";

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AuditInput {
    pub session_id: String,
    pub model_manifest_digest: String,
    pub runtime_manifest_digest: String,
    pub nonce: String,
    pub request_commitment: String,
    pub response_commitment: String,
    pub coverage_commitment: String,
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
    pub response_commitment: String,
    pub coverage_commitment: String,
    pub audit_digest: String,
    pub policy_version: String,
    pub issued_at: u64,
    pub expires_at: u64,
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
    pub response_commitment: String,
    pub coverage_commitment: String,
    pub policy_version: String,
    pub model_manifest_digest: String,
    pub runtime_manifest_digest: String,
    pub issued_at: u64,
    pub expires_at: u64,
}

fn is_hex(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|character| character.is_ascii_digit() || (b'a'..=b'f').contains(&character))
}

fn is_digest(value: &str) -> bool {
    value.strip_prefix("sha256:").is_some_and(is_hex)
}

impl AuditInput {
    pub fn compute_digest(&self) -> String {
        let mut digest = Sha256::new();
        digest.update(b"zro-audit-v5\0");
        for field in [
            &self.session_id,
            &self.model_manifest_digest,
            &self.runtime_manifest_digest,
            &self.nonce,
            &self.request_commitment,
            &self.response_commitment,
            &self.coverage_commitment,
            &self.policy_version,
        ] {
            digest.update((field.len() as u64).to_be_bytes());
            digest.update(field.as_bytes());
        }
        for field in [
            self.issued_at,
            self.expires_at,
            self.persistent_disk_writes,
            self.network_egress_total,
            self.network_egress_allowed,
            self.network_egress_violations,
        ] {
            digest.update(field.to_be_bytes());
        }
        digest.update([
            u8::from(self.request_body_logged),
            u8::from(self.response_body_logged),
        ]);
        format!("sha256:{:x}", digest.finalize())
    }

    pub fn validate_policy(&self) -> Result<(), &'static str> {
        if self.policy_version != BUNDLE_VERSION
            || self.session_id.is_empty()
            || self.session_id.len() > 128
            || !is_hex(&self.nonce)
        {
            return Err("invalid identity or policy version");
        }
        if ![
            &self.model_manifest_digest,
            &self.runtime_manifest_digest,
            &self.request_commitment,
            &self.response_commitment,
            &self.coverage_commitment,
        ]
        .into_iter()
        .all(|value| is_digest(value))
        {
            return Err("invalid content digest");
        }
        let lifetime = self
            .expires_at
            .checked_sub(self.issued_at)
            .ok_or("invalid validity window")?;
        if lifetime == 0 || lifetime > MAX_PROOF_TTL_SECONDS {
            return Err("invalid validity window");
        }
        if self.compute_digest() != self.audit_digest {
            return Err("audit digest mismatch");
        }
        if self
            .network_egress_allowed
            .checked_add(self.network_egress_violations)
            != Some(self.network_egress_total)
        {
            return Err("inconsistent network counters");
        }
        if self.persistent_disk_writes != 0
            || self.network_egress_violations != 0
            || self.request_body_logged
            || self.response_body_logged
        {
            return Err("zero-retention policy violation");
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn vector() -> AuditInput {
        let mut input = AuditInput {
            session_id: "session-vector".to_string(),
            model_manifest_digest: format!("sha256:{}", "a".repeat(64)),
            runtime_manifest_digest: format!("sha256:{}", "b".repeat(64)),
            nonce: "c".repeat(64),
            request_commitment: format!("sha256:{}", "d".repeat(64)),
            response_commitment: format!("sha256:{}", "e".repeat(64)),
            coverage_commitment: format!("sha256:{}", "f".repeat(64)),
            audit_digest: String::new(),
            policy_version: BUNDLE_VERSION.to_string(),
            issued_at: 1000,
            expires_at: 1300,
            persistent_disk_writes: 0,
            network_egress_total: 1,
            network_egress_allowed: 1,
            network_egress_violations: 0,
            request_body_logged: false,
            response_body_logged: false,
        };
        input.audit_digest = input.compute_digest();
        input
    }

    #[test]
    fn python_rust_audit_vector_matches() {
        let input = vector();
        assert_eq!(
            input.audit_digest,
            "sha256:9edb21a2c3ff11ddfe0b0e44615ecbf54f33389360cd7e69a9fa1ba7efa93aab"
        );
        assert_eq!(input.validate_policy(), Ok(()));
    }

    #[test]
    fn timestamp_change_invalidates_digest() {
        let mut input = vector();
        input.issued_at += 1;
        assert!(input.validate_policy().is_err());
    }

    #[test]
    fn network_overflow_is_rejected() {
        let mut input = vector();
        input.network_egress_allowed = u64::MAX;
        input.network_egress_violations = 1;
        input.audit_digest = input.compute_digest();
        assert_eq!(
            input.validate_policy(),
            Err("inconsistent network counters")
        );
    }

    #[test]
    fn digest_recomputation_does_not_hide_policy_violation() {
        let mut input = vector();
        input.persistent_disk_writes = 1;
        input.audit_digest = input.compute_digest();
        assert_eq!(
            input.validate_policy(),
            Err("zero-retention policy violation")
        );
    }
}
