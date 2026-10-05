use proof_types::{AuditInput, PublicCommitment};
use sp1_sdk::{include_elf, prelude::*, Prover, ProverClient, SP1PublicValues, SP1Stdin};

const ELF: Elf = include_elf!("proof-program");

fn sample_input() -> AuditInput {
    AuditInput {
        session_id: "session-sp1-demo".to_string(),
        model_manifest_digest: "sha256:model".to_string(),
        runtime_manifest_digest: "sha256:runtime".to_string(),
        nonce: "00".repeat(32),
        request_commitment: "sha256:request".to_string(),
        policy_version: "0.2.0".to_string(),
        persistent_disk_writes: 0,
        network_egress_total: 0,
        network_egress_allowed: 0,
        network_egress_violations: 0,
        request_body_logged: false,
        response_body_logged: false,
    }
}

#[tokio::main]
async fn main() {
    sp1_sdk::utils::setup_logger();
    let input = sample_input();
    let mut stdin = SP1Stdin::new();
    stdin.write(&input);

    let client = ProverClient::builder().cpu().build().await;
    for scenario in ["disk", "egress", "request_log", "response_log"] {
        let mut invalid = input.clone();
        match scenario {
            "disk" => invalid.persistent_disk_writes = 1,
            "egress" => {
                invalid.network_egress_total = 1;
                invalid.network_egress_violations = 1;
            }
            "request_log" => invalid.request_body_logged = true,
            "response_log" => invalid.response_body_logged = true,
            _ => unreachable!(),
        }
        let mut invalid_stdin = SP1Stdin::new();
        invalid_stdin.write(&invalid);
        let (_, invalid_report) = client
            .execute(ELF, invalid_stdin)
            .await
            .expect("SP1 execution infrastructure failed");
        assert!(
            invalid_report.exit_code != 0,
            "guest accepted {scenario} with exit code {}",
            invalid_report.exit_code
        );
        println!(
            "rejected invalid audit: {scenario} (guest exit code {})",
            invalid_report.exit_code
        );
    }
    let (mut output, report) = client
        .execute(ELF, stdin.clone())
        .await
        .expect("SP1 execution failed");
    println!(
        "executed guest with {} instructions and exit code {}",
        report.total_instruction_count(),
        report.exit_code
    );
    assert_eq!(report.exit_code, 0, "valid guest execution failed");
    let commitment = output.read::<PublicCommitment>();
    assert_eq!(commitment.session_id, input.session_id);
    assert_eq!(commitment.request_commitment, input.request_commitment);

    let proving_key = client.setup(ELF).await.expect("SP1 setup failed");
    let proof = client
        .prove(&proving_key, stdin)
        .core()
        .await
        .expect("SP1 proving failed");
    client
        .verify(&proof, proving_key.verifying_key(), None)
        .expect("SP1 verification failed");
    let mut proved_values = proof.public_values.clone();
    let proved_commitment = proved_values.read::<PublicCommitment>();
    assert_eq!(
        proved_commitment, commitment,
        "proved output differs from execution output"
    );
    let mut tampered_proof = proof.clone();
    let mut tampered_values = proof.public_values.to_vec();
    tampered_values[0] ^= 1;
    tampered_proof.public_values = SP1PublicValues::from(&tampered_values);
    assert!(
        client
            .verify(&tampered_proof, proving_key.verifying_key(), None)
            .is_err(),
        "verifier accepted tampered public values"
    );
    println!("rejected proof with tampered public values");
    println!("verified SP1 proof for the pinned guest program");
}
