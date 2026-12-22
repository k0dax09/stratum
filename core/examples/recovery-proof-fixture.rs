//! Isolated proof verification fixture, not included in release archive.
#[allow(dead_code)]
#[path = "../src/contract.rs"]
mod contract;
#[allow(dead_code)]
#[path = "../src/modules/bundle/mod.rs"]
mod module_bundle;
#[allow(dead_code)] // This isolated verifier does not use the transport receipt.
#[path = "../src/recovery/proof.rs"]
mod recovery_proof;
#[allow(dead_code)]
#[path = "../src/scripts/contract.rs"]
mod script_contract;
use serde::Deserialize;
use std::io::Read;
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Input {
    challenge: recovery_proof::Challenge,
    proof: recovery_proof::Proof,
    public_key: String,
    now: i64,
}
fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut input = String::new();
    std::io::stdin().take(16385).read_to_string(&mut input)?;
    if input.len() > 16384 {
        return Err("oversized proof fixture".into());
    }
    let input: Input = serde_json::from_str(&input)?;
    let key = recovery_proof::decode_hex::<32>(&input.public_key).ok_or("invalid public key")?;
    recovery_proof::verify(&input.challenge, &input.proof, &key, input.now)?;
    println!("PASS: Ed25519 recovery proof verified against exact challenge (fixture only)");
    Ok(())
}
