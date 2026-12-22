//! Pre-update receipt issuance / restored proof fixture. Never packaged.
use std::{fs, io::Read, path::Path};
use stratum_package_helper_experiment::btrfs_evidence::{hex, inspect_dir, Receipt};
fn run() -> Result<(), Box<dyn std::error::Error>> {
    if unsafe { libc::geteuid() } != 0 {
        return Err("root fixture only".into());
    }
    let cmd = fs::read_to_string("/proc/cmdline")?;
    let os = fs::read_to_string("/etc/os-release")?;
    if !os
        .lines()
        .any(|l| matches!(l, "ALT_BRANCH_ID=p11" | "ALT_BRANCH_ID=\"p11\""))
        || !cmd
            .split_whitespace()
            .any(|v| v == "stratum_btrfs_helper_fixture=1")
        || fs::read_dir("/sys/class/net")?.count() != 1
    {
        return Err("isolated ALT fixture only".into());
    }
    let top = Path::new("/mnt/stratum-root-top");
    let snap = inspect_dir(&top.join("root-before"))?;
    match std::env::args().nth(1).as_deref() {
        Some("issue") if cmd.contains("stratum_btrfs_phase=update") => {
            let current = inspect_dir(Path::new("/"))?;
            let root = inspect_dir(&top.join("@"))?;
            if current.fsid != root.fsid || current.id != root.id || current.uuid != root.uuid {
                return Err("unexpected root".into());
            }
            print!("{}", Receipt::issue(&current, &snap)?.encode());
        }
        Some(mode @ ("verify-restored" | "observe-restored"))
            if cmd.contains("stratum_btrfs_phase=restored") =>
        {
            let mut input = String::new();
            fs::File::open(top.join("stratum-receipt.tsv"))?
                .take(513)
                .read_to_string(&mut input)?;
            let receipt = Receipt::decode(&input)?;
            let restored = inspect_dir(Path::new("/"))?;
            receipt.verify_restored(&snap, &restored)?;
            if mode == "verify-restored" {
                println!("PASS: pre-update Btrfs receipt matches booted restored lineage");
            } else {
                fn rpm(args: &[&str]) -> Result<String, Box<dyn std::error::Error>> {
                    let result = std::process::Command::new("/usr/bin/timeout")
                        .args(["10s", "/usr/bin/rpm"])
                        .args(args)
                        .env_clear()
                        .env("LC_ALL", "C")
                        .output()?;
                    if !result.status.success() || result.stdout.len() > 4096 {
                        return Err("RPM integrity not confirmed".into());
                    }
                    Ok(String::from_utf8(result.stdout)?)
                }
                if rpm(&["-q", "--qf", "%{EVR}", "stratum-rollout-fixture"])?.trim() != "1.0-alt1"
                    || !rpm(&["-V", "stratum-rollout-fixture"])?.trim().is_empty()
                {
                    return Err("restored RPM version or integrity mismatch".into());
                }
                let boot = fs::read_to_string("/proc/sys/kernel/random/boot_id")?
                    .trim()
                    .replace('-', "");
                if boot.len() != 32
                    || !boot
                        .bytes()
                        .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
                {
                    return Err("invalid boot ID".into());
                }
                println!(concat!("{{\"provider\":\"btrfs-v1\",\"package\":\"stratum-rollout-fixture\",\"version\":\"1.0-alt1\",\"rpm_verified\":true,",
                    "\"fsid\":\"{}\",\"source_uuid\":\"{}\",\"snapshot_uuid\":\"{}\",\"snapshot_generation\":{},\"snapshot_change_transaction\":{},\"snapshot_creation_transaction\":{},",
                    "\"snapshot_readonly\":true,\"restored_uuid\":\"{}\",\"restored_parent_uuid\":\"{}\",\"boot_id\":\"{}\"}}"),
                    hex(&snap.fsid),hex(&receipt.source_uuid),hex(&snap.uuid),snap.generation,snap.change_transaction,snap.creation_transaction,
                    hex(&restored.uuid),hex(&restored.parent_uuid),boot);
            }
        }
        _ => return Err("invalid fixture operation".into()),
    }
    Ok(())
}
fn main() {
    if let Err(e) = run() {
        eprintln!("receipt denied: {e}");
        std::process::exit(1);
    }
}
