//! Agent enrollment, execution and receipt entry points.
use super::CommandResult;
use crate::{agent, enrollment, modules};
use std::{env, path::PathBuf};

pub(super) fn trust_plan() -> CommandResult {
    let args: Vec<_> = env::args_os().skip(2).collect();
    let [path] = args.as_slice() else {
        return Err(
            "usage: stratum-core agent-trust-plan /absolute/root-owned/candidate.json".into(),
        );
    };
    let result = modules::agent_trust_plan::configured(std::path::Path::new(path))?;
    println!("{}", serde_json::to_string(&result)?);
    Ok(())
}

pub(super) fn enroll(command: &str) -> CommandResult {
    enrollment::enroll(
        &env::var("STRATUM_CORE_URL")?,
        &PathBuf::from(env::var("STRATUM_CORE_CA_CERT")?),
        &PathBuf::from(env::var("STRATUM_CORE_AGENT_DB")?),
        std::io::stdin().lock(),
        command == "agent-reissue",
    )?;
    Ok(())
}

pub(super) fn service_observe() -> CommandResult {
    if env::args_os().count() != 2 {
        return Err("agent-service-operation-observe takes no arguments".into());
    }
    agent::service_operations::observe()?;
    Ok(())
}

pub(super) fn service_run() -> CommandResult {
    let args: Vec<_> = env::args().skip(2).collect();
    let [id, epoch] = args.as_slice() else {
        return Err("expected operation ID and epoch".into());
    };
    agent::service_operations::run(id, epoch)?;
    Ok(())
}

pub(super) fn poll(command: &str) -> CommandResult {
    if command == "agent-recovery-proof-submit" {
        if env::args_os().count() != 2 {
            return Err("agent-recovery-proof-submit reads JSON from stdin only".into());
        }
        if env::var("STRATUM_CORE_RECOVERY_PROOF_GRANT").as_deref() != Ok("recovery.proof.submit") {
            return Err("recovery.proof.submit is not granted".into());
        }
    } else if command == "agent-recovery-health-proof-submit" {
        if env::args_os().count() != 2 {
            return Err("agent-recovery-health-proof-submit reads JSON from stdin only".into());
        }
        if env::var("STRATUM_CORE_RECOVERY_HEALTH_PROOF_GRANT").as_deref()
            != Ok("recovery.health.proof.submit")
        {
            return Err("recovery.health.proof.submit is not granted".into());
        }
    }
    let base = env::var("STRATUM_CORE_URL")?;
    let db = env::var("STRATUM_CORE_AGENT_DB")?;
    let token = match env::var("STRATUM_CORE_AGENT_TOKEN") {
        Ok(token) => token,
        Err(env::VarError::NotPresent) => enrollment::token(std::path::Path::new(&db), &base)?,
        Err(error) => return Err(error.into()),
    };
    let ca = env::var_os("STRATUM_CORE_CA_CERT").map(PathBuf::from);
    if command == "agent-recovery-proof-submit" {
        let receipt =
            agent::submit_recovery_proof(&base, &token, ca.as_deref(), std::io::stdin().lock())?;
        println!("{}", serde_json::to_string(&receipt)?);
    } else if command == "agent-recovery-health-proof-submit" {
        let receipt =
            agent::recovery_health::submit(&base, &token, ca.as_deref(), std::io::stdin().lock())?;
        println!("{}", serde_json::to_string(&receipt)?);
    } else if command == "agent-once" {
        agent::run_once(&base, &token, &db, ca.as_deref())?;
    } else {
        agent::run(&base, &token, &db, ca.as_deref())?;
    }
    Ok(())
}
