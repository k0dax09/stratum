//! Read-only proof experiment; no production installation or arbitrary paths.
use std::{fs, path::Path};
use stratum_package_helper_experiment::btrfs_evidence::{inspect_dir, Receipt};

fn run() -> Result<(), Box<dyn std::error::Error>> {
    if unsafe { libc::geteuid() } != 0 {
        return Err("root fixture only".into());
    }
    let os = fs::read_to_string("/etc/os-release")?;
    let cmd = fs::read_to_string("/proc/cmdline")?;
    if !os
        .lines()
        .any(|line| matches!(line, "ALT_BRANCH_ID=p11" | "ALT_BRANCH_ID=\"p11\""))
        || !cmd
            .split_whitespace()
            .any(|arg| arg == "stratum_d3_helper_fixture=1")
        || fs::read_dir("/sys/class/net")?.count() != 1
    {
        return Err("isolated ALT guest required".into());
    }
    let top = Path::new("/mnt/stratum-btrfs-evidence");
    let source = inspect_dir(&top.join("@"))?;
    let before = inspect_dir(&top.join("root-before"))?;
    let restored = inspect_dir(&top.join("restored-root"))?;
    println!("BTRFS_METADATA source_gen={} snapshot_gen={} snapshot_change={} snapshot_creation={} restored_gen={}",source.generation,before.generation,before.change_transaction,before.creation_transaction,restored.generation);
    if let Ok(old) = fs::read_to_string(top.join("stratum-receipt.tsv")) {
        println!("BTRFS_SAVED_FIXTURE_RECEIPT={}", old.trim_end());
    }

    let receipt = Receipt::issue(&source, &before)?;
    let receipt = Receipt::decode(&receipt.encode())?;
    receipt.verify(&source, &before)?;
    receipt.verify_restored(&before, &restored)?;
    if receipt.verify(&source, &restored).is_ok()
        || receipt.verify_restored(&before, &source).is_ok()
    {
        return Err("wrong lineage unexpectedly accepted".into());
    }
    let mut altered = receipt.clone();
    altered.generation = altered.generation.checked_add(1).ok_or("overflow")?;
    if altered.verify(&source, &before).is_ok() {
        return Err("changed receipt accepted".into());
    }
    println!("PASS: Btrfs kernel evidence snapshot_id={} source_id={} snapshot_tree={} restored_tree={} generation={}",
        receipt.receipt_id(),receipt.source_id,receipt.snapshot_id,restored.id,receipt.generation);
    Ok(())
}
fn main() {
    if let Err(error) = run() {
        eprintln!("evidence denied: {error}");
        std::process::exit(1);
    }
}
