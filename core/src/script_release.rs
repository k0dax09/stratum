//! Signed automation scripts are not installed modules. Their signature domain,
//! grants, allowlist, metadata and execution scratch directory are separate.
use crate::module_bundle::{self, RuntimeKind, MAX_SCRIPT};
pub(crate) use crate::script_contract::*;
use ring::rand::{SecureRandom, SystemRandom};
use std::{
    env, fs,
    os::unix::fs::DirBuilderExt,
    path::{Path, PathBuf},
};
use stratum_module_sdk::{Envelope, SCHEMA};

struct Scratch(PathBuf);
impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}
fn scratch(root: &Path) -> Result<Scratch, &'static str> {
    module_bundle::private_root(root)?;
    let mut random = [0u8; 16];
    SystemRandom::new()
        .fill(&mut random)
        .map_err(|_| "cannot create script scratch name")?;
    let name: String = random.iter().map(|b| format!("{b:02x}")).collect();
    let path = root.join(format!("run-{name}"));
    fs::DirBuilder::new()
        .mode(0o700)
        .create(&path)
        .map_err(|_| "cannot create script scratch")?;
    Ok(Scratch(path))
}
fn authorize(signed: &SignedScript) -> Result<(String, [u8; 32], RuntimeKind), &'static str> {
    if env::var("STRATUM_CORE_SCRIPT_RUN_GRANT").as_deref() != Ok("script.run") {
        return Err("script.run is not granted");
    }
    if !env::var("STRATUM_CORE_SCRIPT_RUN_ALLOWLIST")
        .unwrap_or_default()
        .split(',')
        .any(|id| id == signed.script.id)
    {
        return Err("script ID is not allowed");
    }
    let publisher =
        env::var("STRATUM_SCRIPT_PUBLISHER").map_err(|_| "script publisher not configured")?;
    let key = env::var("STRATUM_SCRIPT_PUBLISHER_KEY")
        .ok()
        .and_then(|k| module_bundle::decode_hex::<32>(&k))
        .ok_or("script key not configured")?;
    verify_metadata(signed, &publisher, &key)?;
    let runtime = kind(&signed.script.engine).ok_or("invalid script engine")?;
    crate::module_runtime::resolve(runtime)?;
    Ok((publisher, key, runtime))
}
pub(crate) fn preflight(signed: &SignedScript) -> Result<(), &'static str> {
    authorize(signed).map(|_| ())
}
fn execute(signed: &SignedScript, data: &[u8], input: &[u8]) -> Result<Vec<u8>, &'static str> {
    let (publisher, key, runtime) = authorize(signed)?;
    verify(signed, &publisher, &key, data)?;
    let root = env::var_os("STRATUM_SCRIPT_SCRATCH_DIR")
        .map(PathBuf::from)
        .ok_or("script scratch directory not configured")?;
    let stage = scratch(&root)?;
    let file = stage.0.join("script");
    module_bundle::write_private(&file, data, 0o400)?;
    crate::external_module::run_sandbox_kind(&file, runtime, input)
}
pub(crate) fn run(
    signed: &SignedScript,
    data: &[u8],
    input: &ScriptInput,
) -> Result<Receipt, &'static str> {
    if !input.valid_for(&signed.script) {
        return Err("script input schema mismatch");
    }
    let mut bytes = Vec::new();
    let result = match input {
        ScriptInput::Ping {} => {
            let request = Envelope::ping(&signed.script.id);
            request
                .write(&mut bytes)
                .map_err(|_| "invalid script input")?;
            let reply = Envelope::read(execute(signed, data, &bytes)?.as_slice())
                .map_err(|_| "invalid script response")?;
            if reply != request.pong() {
                return Err("unexpected script response");
            }
            ScriptResult::Ping { reply }
        }
        ScriptInput::PackageAssess {
            package,
            desired_version,
        } => {
            let request = crate::external_module::package_request(package, desired_version)?;
            request
                .write(&mut bytes)
                .map_err(|_| "invalid script input")?;
            let verdict = crate::external_module::checked_package_reply(
                &request,
                &execute(signed, data, &bytes)?,
            )?;
            if verdict == stratum_module_sdk::package_assess::Verdict::QueryError {
                return Err("package query failed");
            }
            ScriptResult::PackageAssess {
                package: package.clone(),
                desired_version: desired_version.clone(),
                verdict,
            }
        }
    };
    Ok(Receipt {
        script: signed.script.id.clone(),
        version: signed.script.version.clone(),
        sha256: signed.script.sha256.clone(),
        result,
    })
}
// Explicit local check of signed source, not a module installation or a remote task.
pub(crate) fn check(id: &str, version: &str) -> Result<Envelope, &'static str> {
    if !module_bundle::valid_id(id) || !module_bundle::valid_version(version) {
        return Err("invalid script ID or version");
    }
    let root = env::var_os("STRATUM_LOCAL_SCRIPT_DIR")
        .map(PathBuf::from)
        .ok_or("local script directory not configured")?;
    let dir = root.join(id).join(version);
    for p in [&root, &root.join(id), &dir] {
        crate::module_catalog::real_directory(p)?;
    }
    let signed: SignedScript = serde_json::from_slice(&crate::module_catalog::safe_read(
        &dir.join("script.json"),
        16384,
    )?)
    .map_err(|_| "invalid script manifest")?;
    if signed.script.id != id || signed.script.version != version || signed.script.schema != SCHEMA
    {
        return Err("script ID, version or schema mismatch");
    }
    let data = crate::module_catalog::safe_read(&dir.join("script"), MAX_SCRIPT)?;
    let request = Envelope::ping(id);
    let mut input = Vec::new();
    request
        .write(&mut input)
        .map_err(|_| "invalid script input")?;
    let output = execute(&signed, &data, &input)?;
    let reply = Envelope::read(output.as_slice()).map_err(|_| "invalid script response")?;
    if reply != request.pong() {
        return Err("unexpected script response");
    }
    Ok(reply)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ring::signature::{Ed25519KeyPair, KeyPair};
    fn hex(data: &[u8]) -> String {
        data.iter().map(|b| format!("{b:02x}")).collect()
    }
    #[test]
    fn signatures_use_separate_domains_and_verify_exact_source() {
        let data = b"print('fixture')\n";
        let key = Ed25519KeyPair::from_seed_unchecked(&[42; 32]).unwrap();
        let public: &[u8; 32] = key.public_key().as_ref().try_into().unwrap();
        for engine in ["bash", "lua54"] {
            let script = ScriptRelease {
                id: "example".into(),
                version: "1.0".into(),
                engine: engine.into(),
                schema: "ping".into(),
                publisher: "lab".into(),
                author: "Автор".into(),
                license: "AGPL-3.0-only".into(),
                permissions: vec![],
                size: data.len() as u64,
                sha256: hex(ring::digest::digest(&ring::digest::SHA256, data).as_ref()),
            };
            let bytes = signing_bytes(&script);
            let signature = hex(key.sign(&bytes).as_ref());
            let mut signed = SignedScript { script, signature };
            assert!(verify(&signed, "lab", public, data).is_ok());
            assert!(verify(&signed, "other", public, data).is_err());
            assert!(verify(&signed, "lab", public, b"changed").is_err());
            let mut wrong = b"STRATUM-MODULE-RELEASE-V1\0".to_vec();
            wrong.extend(serde_json::to_vec(&signed.script).unwrap());
            signed.signature = hex(key.sign(&wrong).as_ref());
            assert!(verify(&signed, "lab", public, data).is_err());
            signed.script.engine = "python3".into();
            assert!(!valid_shape(&signed));
        }
    }
}
