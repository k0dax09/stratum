//! Explicit local module and script checks, with the existing grants.
use super::CommandResult;
use crate::{external_module, script_release, snapshot_preflight};
use std::env;

pub(super) fn script_check() -> CommandResult {
    let args: Vec<_> = env::args().skip(2).collect();
    let [id, version] = args.as_slice() else {
        return Err("expected script ID and version".into());
    };
    println!(
        "{}",
        serde_json::to_string(&script_release::check(id, version)?)?
    );
    Ok(())
}

pub(super) fn module_check() -> CommandResult {
    let args: Vec<_> = env::args().skip(2).collect();
    let [id] = args.as_slice() else {
        return Err("expected one module ID".into());
    };
    println!("{}", serde_json::to_string(&external_module::check(id)?)?);
    Ok(())
}

pub(super) fn package_assess() -> CommandResult {
    let args: Vec<_> = env::args().skip(2).collect();
    let [id, package, version] = args.as_slice() else {
        return Err("expected module ID, package and exact version".into());
    };
    println!(
        "{}",
        serde_json::to_string(&external_module::package_assess(id, package, version)?)?
    );
    Ok(())
}

pub(super) fn snapshot_preflight() -> CommandResult {
    if env::args_os().count() != 2 {
        return Err("snapshot-preflight takes no arguments".into());
    }
    println!(
        "{}",
        serde_json::to_string(&snapshot_preflight::inspect()?)?
    );
    Ok(())
}

pub(super) fn os_release_check() -> CommandResult {
    println!("{}", external_module::read_os_release()?);
    Ok(())
}
