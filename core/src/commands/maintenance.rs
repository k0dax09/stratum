//! Local diagnostics, database migration and server maintenance commands.
use super::CommandResult;
#[cfg(feature = "postgres-storage")]
use crate::migration_command;
use crate::{api, db, support_export};
use std::env;

pub(super) fn export_support() -> CommandResult {
    let args: Vec<_> = env::args_os().skip(2).collect();
    let [group, path] = args.as_slice() else {
        return Err("usage: stratum-core support-export GROUP /absolute/private/new.json".into());
    };
    let group = group.to_str().ok_or("invalid support group")?;
    support_export::run(group, std::path::Path::new(path))?;
    println!("Support report written locally.");
    Ok(())
}

pub(super) fn snapshot_check() -> CommandResult {
    let args: Vec<_> = env::args_os().skip(2).collect();
    let [path] = args.as_slice() else {
        return Err(
            "usage: stratum-core sqlite-snapshot-check /absolute/private/snapshot.sqlite".into(),
        );
    };
    let result = db::sqlite_snapshot::check(std::path::Path::new(path))?;
    println!("{}", serde_json::to_string(&result)?);
    Ok(())
}

pub(super) fn migrate_sqlite() -> CommandResult {
    #[cfg(feature = "postgres-storage")]
    {
        let args: Vec<_> = env::args_os().skip(2).collect();
        let (path, apply) = match args.as_slice() {
            [path] => (path, false),
            [flag, path] if flag == "--apply" => (path, true),
            _ => return Err(
                "usage: stratum-core migrate-sqlite [--apply] /absolute/private/snapshot.sqlite"
                    .into(),
            ),
        };
        migration_command::run(std::path::Path::new(path), apply)?;
        Ok(())
    }
    #[cfg(not(feature = "postgres-storage"))]
    Err("migration requires the postgres-storage build feature".into())
}

pub(super) fn service_lease_public_key() -> CommandResult {
    let args: Vec<_> = env::args_os().skip(2).collect();
    let [path] = args.as_slice() else {
        return Err("expected private lease seed file path".into());
    };
    println!(
        "{}",
        api::service_lease_signer::public_key(std::path::Path::new(path))?
    );
    Ok(())
}
