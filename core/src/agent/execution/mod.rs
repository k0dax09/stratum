//! Typed assignment execution. Transport owns claim/report; this module owns the outcome.
mod host_actions;
mod local_label;
mod managed;

use crate::contract::{Action, Assignment, Outcome, Report};
use reqwest::{blocking::Client, Url};
use std::error::Error;

pub(super) fn execute(
    client: &Client,
    base: &Url,
    token: &str,
    local_db: &str,
    assignment: &Assignment,
) -> Result<Report, Box<dyn Error>> {
    let (outcome, detail) = match &assignment.action {
        // Label persistence errors abort polling without acknowledging the task.
        Action::DeviceLabel { .. } => (Outcome::Applied, local_label::apply(local_db, assignment)?),
        action if !action.validate() => (Outcome::Failed, "invalid assignment".into()),
        Action::ModuleInstall { release } => managed_outcome(managed::install_module(
            client, base, token, assignment, release,
        ))?,
        Action::ModuleReplace {
            release,
            previous,
            restore,
        } => managed_outcome(managed::replace_module(
            client, base, token, assignment, release, previous, *restore,
        ))?,
        Action::ModuleRemove { id, previous } => {
            outcome(managed::remove_module(base, id, previous))
        }
        Action::ModuleStatus { id } => outcome(managed::status_module(base, id)),
        Action::ModuleInvoke { release, input } => {
            outcome(managed::invoke_module(base, release, input))
        }
        Action::ScriptRun { script, input } => managed_outcome(managed::run_script(
            client, base, token, assignment, script, input,
        ))?,
        action => match host_actions::execute(action) {
            Ok(report) => report,
            Err(error) => (Outcome::Failed, error.to_owned()),
        },
    };
    Ok(Report {
        attempt: assignment.attempt,
        outcome,
        detail,
    })
}

fn outcome(result: Result<String, &'static str>) -> (Outcome, String) {
    match result {
        Ok(detail) => (Outcome::Applied, detail),
        Err(error) => (Outcome::Failed, error.into()),
    }
}

fn managed_outcome(
    result: Result<String, managed::ManagedFailure>,
) -> Result<(Outcome, String), Box<dyn Error>> {
    match result {
        Ok(detail) => Ok((Outcome::Applied, detail)),
        Err(managed::ManagedFailure::Rejected(reason)) => Ok((Outcome::Failed, reason.into())),
        Err(managed::ManagedFailure::Deferred(error)) => Err(error),
    }
}
