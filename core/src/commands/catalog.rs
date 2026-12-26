//! Explicit local package, catalog and publisher trust administration.
use super::CommandResult;
use crate::{module_bundle, modules};
use std::env;

pub(super) fn package_inspect() -> CommandResult {
    let args: Vec<_> = env::args_os().skip(2).collect();
    let (path, signer) = match args.as_slice() {
        [path] => (path, None),
        [path, publisher_flag, publisher, key_flag, key] if publisher_flag == "--publisher" && key_flag == "--public-key" => {
            let publisher = publisher.to_str().ok_or("invalid publisher identifier")?;
            let key = key.to_str().and_then(module_bundle::decode_hex::<32>)
                .filter(|key| key != &[0; 32]).ok_or("invalid Ed25519 public key (expected nonzero lowercase hex)")?;
            (path, Some((publisher, key)))
        }
        _ => return Err("usage: stratum-core module-package-inspect FILE.stratummod [--publisher ID --public-key HEX]".into()),
    };
    let inspected = modules::package::inspect(
        std::path::Path::new(path),
        signer.as_ref().map(|(publisher, key)| (*publisher, key)),
    )?;
    println!("{}", serde_json::to_string_pretty(&inspected)?);
    Ok(())
}

pub(super) fn package_envelope() -> CommandResult {
    let args: Vec<_> = env::args_os().skip(2).collect();
    let [path] = args.as_slice() else {
        return Err("usage: stratum-core module-package-envelope FILE.stratummod".into());
    };
    use std::io::Write;
    let bytes = modules::package::read(std::path::Path::new(path))?;
    std::io::stdout().lock().write_all(&bytes)?;
    Ok(())
}

pub(super) fn import() -> CommandResult {
    let args: Vec<_> = env::args_os().skip(2).collect();
    let (path, apply) = match args.as_slice() {
        [path] => (path, false),
        [flag, path] if flag == "--apply" => (path, true),
        _ => {
            return Err(
                "usage: stratum-core catalog-import [--apply] /absolute/staging/ID/VERSION".into(),
            )
        }
    };
    let result = modules::admission::configured(std::path::Path::new(path), apply)?;
    println!("{}", serde_json::to_string(&result)?);
    Ok(())
}

pub(super) fn registry_cache_init() -> CommandResult {
    let args: Vec<_> = env::args_os().skip(2).collect();
    let [path] = args.as_slice() else {
        return Err(
            "usage: stratum-core module-registry-cache-init /absolute/private/index.json".into(),
        );
    };
    modules::registry_cache::Cache::initialize(std::path::Path::new(path))?;
    println!("registry cache initialized");
    Ok(())
}

pub(super) fn admission_audit_init() -> CommandResult {
    let args: Vec<_> = env::args_os().skip(2).collect();
    let [path] = args.as_slice() else {
        return Err(
            "usage: stratum-core catalog-admission-audit-init /absolute/private/import-errors.json"
                .into(),
        );
    };
    let history =
        modules::admission_journal::AdmissionJournal::initialize(std::path::Path::new(path))?;
    println!("{}", serde_json::to_string(&history)?);
    Ok(())
}

pub(super) fn trust_apply() -> CommandResult {
    let args: Vec<_> = env::args_os().skip(2).collect();
    let [apply, expect, digest, candidate_flag, candidate_digest, reason_flag, reason, path] =
        args.as_slice()
    else {
        return Err("usage: stratum-core catalog-trust-apply --apply --expect SHA256 --expect-candidate SHA256 --reason REASON CANDIDATE".into());
    };
    if apply != "--apply"
        || expect != "--expect"
        || candidate_flag != "--expect-candidate"
        || reason_flag != "--reason"
    {
        return Err("explicit --apply, --expect, --expect-candidate and --reason required".into());
    }
    let digest = digest.to_str().ok_or("invalid revision digest")?;
    let candidate_digest = candidate_digest
        .to_str()
        .ok_or("invalid candidate policy digest")?;
    let reason = reason.to_str().ok_or("invalid policy reason")?;
    let receipt = modules::trust_apply::configured(
        std::path::Path::new(path),
        digest,
        candidate_digest,
        reason,
    )?;
    println!("{}", serde_json::to_string(&receipt)?);
    Ok(())
}

pub(super) fn trust_history() -> CommandResult {
    if env::args_os().count() != 2 {
        return Err("catalog-trust-history takes no arguments".into());
    }
    println!(
        "{}",
        serde_json::to_string(&modules::trust_apply::history()?)?
    );
    Ok(())
}

pub(super) fn trust_plan() -> CommandResult {
    let args: Vec<_> = env::args_os().skip(2).collect();
    let [path] = args.as_slice() else {
        return Err(
            "usage: stratum-core catalog-trust-plan /absolute/root-owned/candidate.json".into(),
        );
    };
    let result = modules::trust_plan::configured(std::path::Path::new(path))?;
    println!("{}", serde_json::to_string(&result)?);
    Ok(())
}
