use base64::{engine::general_purpose::STANDARD, Engine as _};
use bincode::Options;
use proof_types::{
    AuditInput, ProofBundle, PublicCommitment, BUNDLE_VERSION, PROOF_SYSTEM, SP1_VERSION,
};
use sha2::{Digest, Sha256};
use sp1_sdk::{include_elf, prelude::*, Prover, ProverClient, SP1ProofWithPublicValues, SP1Stdin};
use std::{
    env,
    error::Error,
    io::{self, Read},
};

const ELF: Elf = include_elf!("proof-program");

#[derive(Debug)]
struct InvalidProofError(&'static str);

impl std::fmt::Display for InvalidProofError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(self.0)
    }
}

impl Error for InvalidProofError {}

fn guest_program_id() -> String {
    let digest = Sha256::digest(&*ELF);
    format!("sha256:{digest:x}")
}

fn read_stdin_json<T: serde::de::DeserializeOwned>() -> Result<T, Box<dyn Error>> {
    let mut input = String::new();
    io::stdin().read_to_string(&mut input)?;
    Ok(serde_json::from_str(&input)?)
}

fn sample_input() -> AuditInput {
    let mut input = AuditInput {
        session_id: "session-sp1-demo".to_string(),
        model_manifest_digest: format!("sha256:{}", "a".repeat(64)),
        runtime_manifest_digest: format!("sha256:{}", "b".repeat(64)),
        nonce: "00".repeat(32),
        request_commitment: format!("sha256:{}", "c".repeat(64)),
        response_commitment: format!("sha256:{}", "d".repeat(64)),
        coverage_commitment: format!("sha256:{}", "f".repeat(64)),
        audit_digest: "sha256:audit".to_string(),
        policy_version: BUNDLE_VERSION.to_string(),
        persistent_disk_writes: 0,
        network_egress_total: 0,
        network_egress_allowed: 0,
        network_egress_violations: 0,
        request_body_logged: false,
        response_body_logged: false,
        issued_at: 1791158400,
        expires_at: 1791158460,
    };
    input.audit_digest = input.compute_digest();
    input
}

async fn run_negative_sample_tests(
    client: &impl Prover,
    input: &AuditInput,
) -> Result<(), Box<dyn Error>> {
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
        invalid.audit_digest = invalid.compute_digest();
        let mut stdin = SP1Stdin::new();
        stdin.write(&invalid);
        let (_, report) = client.execute(ELF, stdin).await?;
        if report.exit_code == 0 {
            return Err(format!("guest accepted invalid sample: {scenario}").into());
        }
        eprintln!(
            "rejected invalid audit: {scenario} (guest exit code {})",
            report.exit_code
        );
    }
    Ok(())
}
async fn prove(input: AuditInput) -> Result<(), Box<dyn Error>> {
    if input.validate_policy().is_err() {
        println!("{{\"error_code\":\"POLICY_REJECTED\"}}");
        std::process::exit(3);
    }
    let mut stdin = SP1Stdin::new();
    stdin.write(&input);
    let client = ProverClient::builder().cpu().build().await;
    let (mut output, report) = client.execute(ELF, stdin.clone()).await?;
    if report.exit_code != 0 {
        return Err(format!("guest rejected input with exit code {}", report.exit_code).into());
    }
    let commitment = output.read::<PublicCommitment>();
    if commitment.audit_digest != input.audit_digest {
        return Err("guest commitment audit digest mismatch".into());
    }

    let proving_key = client.setup(ELF).await?;
    let proof = client.prove(&proving_key, stdin).core().await?;
    client.verify(&proof, proving_key.verifying_key(), None)?;
    let serialized_proof = bincode::serialize(&proof)?;
    let public_values = proof.public_values.to_vec();
    let bundle = ProofBundle {
        bundle_version: BUNDLE_VERSION.to_string(),
        proof_id: format!("proof-{}", input.session_id),
        proof_system: PROOF_SYSTEM.to_string(),
        proof_system_version: SP1_VERSION.to_string(),
        proof_status: "ready".to_string(),
        proof_encoding: "base64-bincode".to_string(),
        proof_bytes: STANDARD.encode(serialized_proof),
        public_values: STANDARD.encode(public_values),
        guest_program_id: guest_program_id(),
        audit_digest: input.audit_digest,
        session_id: input.session_id,
        nonce: input.nonce,
        request_commitment: input.request_commitment,
        response_commitment: input.response_commitment,
        coverage_commitment: input.coverage_commitment,
        policy_version: input.policy_version,
        model_manifest_digest: input.model_manifest_digest,
        runtime_manifest_digest: input.runtime_manifest_digest,
        issued_at: input.issued_at,
        expires_at: input.expires_at,
    };
    println!("{}", serde_json::to_string(&bundle)?);
    Ok(())
}

async fn execute(input: AuditInput) -> Result<(), Box<dyn Error>> {
    let mut stdin = SP1Stdin::new();
    stdin.write(&input);
    let client = ProverClient::builder().cpu().build().await;
    let (_, report) = client.execute(ELF, stdin).await?;
    if report.exit_code != 0 {
        println!(
            "{}",
            serde_json::json!({"error_code": "POLICY_REJECTED", "exit_code": report.exit_code})
        );
        std::process::exit(3);
    }
    println!("{}", serde_json::json!({"exit_code": 0}));
    Ok(())
}

async fn verify(bundle: ProofBundle) -> Result<(), Box<dyn Error>> {
    if bundle.bundle_version != BUNDLE_VERSION
        || bundle.proof_system != PROOF_SYSTEM
        || bundle.proof_system_version != SP1_VERSION
        || bundle.proof_status != "ready"
        || bundle.proof_encoding != "base64-bincode"
        || bundle.guest_program_id != guest_program_id()
    {
        return Err(InvalidProofError("bundle metadata mismatch").into());
    }
    let proof_bytes = STANDARD
        .decode(bundle.proof_bytes)
        .map_err(|_| InvalidProofError("invalid proof encoding"))?;
    let proof: SP1ProofWithPublicValues = bincode::DefaultOptions::new()
        .with_fixint_encoding()
        .with_limit(32 * 1024 * 1024)
        .reject_trailing_bytes()
        .deserialize(&proof_bytes)
        .map_err(|_| InvalidProofError("invalid proof serialization"))?;
    let client = ProverClient::builder().cpu().build().await;
    let proving_key = client.setup(ELF).await?;
    client
        .verify(&proof, proving_key.verifying_key(), None)
        .map_err(|_| InvalidProofError("invalid cryptographic proof"))?;
    let public_values = STANDARD
        .decode(bundle.public_values)
        .map_err(|_| InvalidProofError("invalid public values encoding"))?;
    if proof.public_values.to_vec() != public_values {
        return Err(InvalidProofError("public values mismatch").into());
    }
    let mut values = proof.public_values.clone();
    let commitment = values.read::<PublicCommitment>();
    if commitment.session_id != bundle.session_id
        || commitment.model_manifest_digest != bundle.model_manifest_digest
        || commitment.runtime_manifest_digest != bundle.runtime_manifest_digest
        || commitment.nonce != bundle.nonce
        || commitment.request_commitment != bundle.request_commitment
        || commitment.response_commitment != bundle.response_commitment
        || commitment.coverage_commitment != bundle.coverage_commitment
        || commitment.issued_at != bundle.issued_at
        || commitment.expires_at != bundle.expires_at
        || commitment.audit_digest != bundle.audit_digest
        || commitment.policy_version != bundle.policy_version
        || !commitment.zero_persistent_disk_write
        || !commitment.zero_network_egress_violation
        || !commitment.no_sensitive_logging
    {
        return Err(InvalidProofError("public commitment mismatch").into());
    }
    println!(
        "{}",
        serde_json::json!({"verified": true, "proof_id": bundle.proof_id})
    );
    Ok(())
}

#[tokio::main]
async fn main() {
    sp1_sdk::utils::setup_logger();
    let result = async {
        match env::args().nth(1).as_deref() {
            Some("--verify") => verify(read_stdin_json()?).await,
            Some("--execute") => execute(read_stdin_json()?).await,
            Some("--sample") => {
                let input = sample_input();
                let client = ProverClient::builder().cpu().build().await;
                run_negative_sample_tests(&client, &input).await?;
                prove(input).await
            }
            None => prove(read_stdin_json()?).await,
            Some(mode) => Err(format!("unsupported mode: {mode}").into()),
        }
    }
    .await;
    if let Err(error) = result {
        eprintln!("proof-host error: {error}");
        let is_invalid_proof = error.downcast_ref::<InvalidProofError>().is_some();
        let error_code = if is_invalid_proof {
            "INVALID_PROOF"
        } else {
            "BACKEND_UNAVAILABLE"
        };
        println!("{}", serde_json::json!({"error_code": error_code}));
        std::process::exit(if is_invalid_proof { 4 } else { 1 });
    }
}
