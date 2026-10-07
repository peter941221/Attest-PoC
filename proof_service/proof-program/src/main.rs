#![no_main]
sp1_zkvm::entrypoint!(main);

use proof_types::{AuditInput, PublicCommitment};

pub fn main() {
    let audit = sp1_zkvm::io::read::<AuditInput>();
    audit.validate_policy().expect("invalid audit policy input");
    assert_eq!(
        audit.persistent_disk_writes, 0,
        "persistent disk write detected"
    );
    assert_eq!(
        audit.network_egress_total,
        audit.network_egress_allowed + audit.network_egress_violations,
        "inconsistent network counters"
    );
    assert_eq!(
        audit.network_egress_violations, 0,
        "network egress violation detected"
    );
    assert!(!audit.request_body_logged, "request body logging detected");
    assert!(
        !audit.response_body_logged,
        "response body logging detected"
    );

    sp1_zkvm::io::commit(&PublicCommitment {
        session_id: audit.session_id,
        model_manifest_digest: audit.model_manifest_digest,
        runtime_manifest_digest: audit.runtime_manifest_digest,
        nonce: audit.nonce,
        request_commitment: audit.request_commitment,
        response_commitment: audit.response_commitment,
        coverage_commitment: audit.coverage_commitment,
        audit_digest: audit.audit_digest,
        policy_version: audit.policy_version,
        issued_at: audit.issued_at,
        expires_at: audit.expires_at,
        zero_persistent_disk_write: true,
        zero_network_egress_violation: true,
        no_sensitive_logging: true,
    });
}
