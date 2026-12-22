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

struct Scratch {
    path: PathBuf,
    _lock: fs::File,
}
impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}
fn scratch(root: &Path) -> Result<Scratch, &'static str> {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    let uid = module_bundle::private_root(root)?;
    // Lock the private directory itself, so there is no persistent lock file.
    // Only the current runner may collect abandoned, precisely named runs.
    let lock = fs::File::open(root).map_err(|_| "cannot open script scratch directory")?;
    lock.try_lock()
        .map_err(|_| "script scratch directory busy")?;
    for entry in fs::read_dir(root).map_err(|_| "cannot inspect script scratch")? {
        let entry = entry.map_err(|_| "cannot inspect script scratch")?;
        let name = entry.file_name();
        let valid = name
            .to_str()
            .and_then(|s| s.strip_prefix("run-"))
            .is_some_and(|s| module_bundle::decode_hex::<16>(s).is_some());
        let meta = fs::symlink_metadata(entry.path())
            .map_err(|_| "cannot inspect abandoned script scratch")?;
        if !valid || !meta.is_dir() || meta.uid() != uid || meta.permissions().mode() & 0o077 != 0 {
            return Err("unexpected entry in private script scratch");
        }
        fs::remove_dir_all(entry.path()).map_err(|_| "cannot collect abandoned script scratch")?;
    }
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
    Ok(Scratch { path, _lock: lock })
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
    let (publisher, key) =
        crate::publisher_trust::script_agent(&signed.script.id, &signed.script.publisher)?;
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
    let file = stage.path.join("script");
    module_bundle::write_private(&file, data, 0o400)?;
    crate::runtime::sandbox::run_sandbox_kind(&file, runtime, input)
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
    fn scratch_collects_abandoned_runs_and_locks_active_run() {
        use std::os::unix::fs::PermissionsExt;
        let tmp = tempfile::tempdir().unwrap();
        fs::set_permissions(tmp.path(), fs::Permissions::from_mode(0o700)).unwrap();
        let stale = tmp.path().join(format!("run-{}", "11".repeat(16)));
        fs::DirBuilder::new().mode(0o700).create(&stale).unwrap();
        fs::write(stale.join("script"), b"abandoned").unwrap();
        let stage = scratch(tmp.path()).unwrap();
        assert!(!stale.exists());
        assert!(scratch(tmp.path()).is_err());
        assert!(stage.path.exists());
        drop(stage);
        assert!(fs::read_dir(tmp.path()).unwrap().next().is_none());
        fs::write(tmp.path().join("unrelated"), b"do not delete").unwrap();
        assert!(scratch(tmp.path()).is_err());
        assert!(tmp.path().join("unrelated").exists());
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
