//! Experimental one-shot service operation repository, separate from
//! ordinary task claims and agent execution. Both DB adapters use
//! this same state machine; transactions distinguish committed refusals from
//! storage failures (which always roll back).

use super::TaskAgent;
use crate::{api::ApiError, module_bundle::valid_id};
use serde::{Deserialize, Serialize};

pub(in crate::api) use crate::service_operations_contract::*;

#[derive(Clone, Debug, Eq, PartialEq)]
pub(in crate::api) struct Record {
    pub id: String,
    pub epoch: String,
    pub device: String,
    pub group: String,
    credential: Vec<u8>,
    pub command: Command,
    pub created_at: i64,
    pub issue: Option<Issue>,
    pub terminal: Option<Terminal>,
}
impl Record {
    pub(in crate::api) fn phase(&self) -> Phase {
        match self.terminal.as_ref().map(|t| &t.receipt) {
            None if self.issue.is_none() => Phase::Queued,
            None => Phase::Issued,
            Some(Receipt::Agent {
                report: Report::Applied { .. },
            }) => Phase::Applied,
            Some(Receipt::Agent {
                report: Report::Denied { .. },
            }) => Phase::Denied,
            Some(Receipt::Agent {
                report: Report::Uncertain,
            }) => Phase::Uncertain,
            Some(Receipt::Fence { .. }) if self.issue.is_none() => Phase::Denied,
            Some(Receipt::Fence { .. }) => Phase::Uncertain,
        }
    }
    fn authentic(&self, agent: &TaskAgent<'_>, epoch: &str, key: Option<&[u8]>) -> bool {
        self.epoch == epoch
            && self.device == agent.device
            && self.group == agent.group
            && self.credential.as_slice() == agent.credential
            && key == Some(agent.credential)
    }
}
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub(in crate::api) struct Assignment {
    pub id: String,
    pub epoch: String,
    pub device: String,
    pub group: String,
    pub command: Command,
    #[serde(flatten)]
    pub issue: Issue,
}

/// Backend row layout shared by SQLite and PostgreSQL. Never deserialize a
/// malformed stored object as a new queued operation.
pub(in crate::api) struct Raw {
    pub id: String,
    pub epoch: String,
    pub device: String,
    pub group: String,
    pub credential: Vec<u8>,
    pub request: String,
    pub created_at: i64,
    pub issued_at: Option<i64>,
    pub deadline: Option<i64>,
    pub terminal_at: Option<i64>,
    pub outcome: Option<String>,
    pub receipt: Option<String>,
}
fn corrupted() -> ApiError {
    ApiError::internal("invalid stored service operation")
}
fn json<T: Serialize>(value: &T) -> Result<String, ApiError> {
    serde_json::to_string(value).map_err(ApiError::internal)
}
fn parse_exact<T: for<'a> Deserialize<'a> + Serialize>(raw: &str) -> Result<T, ApiError> {
    if raw.is_empty() || raw.len() > 2048 {
        return Err(corrupted());
    }
    let parsed: T = serde_json::from_str(raw).map_err(|_| corrupted())?;
    if json(&parsed)? != raw {
        return Err(corrupted());
    }
    Ok(parsed)
}
impl Raw {
    pub(in crate::api) fn decode(self) -> Result<Record, ApiError> {
        let command: Command = parse_exact(&self.request)?;
        if !id_valid(&self.id)
            || !id_valid(&self.epoch)
            || !valid_id(&self.device)
            || !valid_id(&self.group)
            || self.credential.len() != 32
            || self.created_at < 0
            || !command.valid()
        {
            return Err(corrupted());
        }
        let issue = match (self.issued_at, self.deadline) {
            (None, None) => None,
            (Some(a), Some(b)) if a >= self.created_at && b > a && b - a <= 120 => Some(Issue {
                issued_at: a,
                deadline: b,
            }),
            _ => return Err(corrupted()),
        };
        let (terminal, stored_outcome) = match (self.terminal_at, self.outcome, self.receipt) {
            (None, None, None) => (None, None),
            (Some(at), Some(outcome), Some(raw)) if at >= self.created_at => {
                let receipt: Receipt = parse_exact(&raw)?;
                match (&receipt, issue) {
                    (
                        Receipt::Agent {
                            report: Report::Applied { after },
                        },
                        Some(i),
                    ) if at >= i.issued_at && at < i.deadline && command.confirms(after) => {}
                    (
                        Receipt::Agent {
                            report: Report::Denied { .. } | Report::Uncertain,
                        },
                        Some(i),
                    ) if at >= i.issued_at && at < i.deadline => {}
                    (Receipt::Fence { .. }, Some(i)) if at >= i.issued_at => {}
                    (Receipt::Fence { reason }, None) if *reason != Fence::LeaseExpired => {}
                    _ => return Err(corrupted()),
                }
                (Some(Terminal { at, receipt }), Some(outcome))
            }
            _ => return Err(corrupted()),
        };
        let r = Record {
            id: self.id,
            epoch: self.epoch,
            device: self.device,
            group: self.group,
            credential: self.credential,
            command,
            created_at: self.created_at,
            issue,
            terminal,
        };
        if stored_outcome
            .as_deref()
            .is_some_and(|s| s != r.phase().token())
        {
            return Err(corrupted());
        }
        Ok(r)
    }
}

pub(in crate::api) const SELECT:&str="SELECT o.id,o.epoch,o.device_id,o.group_id,o.credential,o.request,o.created_at,i.issued_at,i.deadline,r.terminal_at,r.outcome,r.receipt FROM service_operations o LEFT JOIN service_operation_issues i ON i.operation_id=o.id LEFT JOIN service_operation_results r ON r.operation_id=o.id";
pub(in crate::api) const ACTIVE_KEY:&str="SELECT i.digest FROM identities i JOIN devices d ON d.id=i.id AND d.group_id=i.group_id WHERE i.role='agent' AND i.id=$1 AND i.group_id=$2 AND NOT EXISTS(SELECT 1 FROM revoked_agent_keys r WHERE r.digest=i.digest) LIMIT 2";

/// Shared internal transaction abstraction. SQLite's implementation only runs
/// synchronous DB methods; a future HTTP caller must isolate its blocking work.
pub(in crate::api) trait Tx {
    async fn active_epoch(&self) -> Result<Option<String>, ApiError>;
    async fn epoch_exists(&self, id: &str) -> Result<bool, ApiError>;
    async fn activate_epoch(&self, id: &str, now: i64) -> Result<(), ApiError>;
    async fn active_key(&self, device: &str, group: &str) -> Result<Option<Vec<u8>>, ApiError>;
    async fn read(&self, id: &str) -> Result<Option<Record>, ApiError>;
    async fn pending(&self, device: Option<&str>) -> Result<Vec<Record>, ApiError>;
    async fn has_uncertain(&self, device: &str) -> Result<bool, ApiError>;
    async fn create(&self, r: &Record, request: &str) -> Result<(), ApiError>;
    async fn issue(&self, r: &Record, issue: Issue) -> Result<(), ApiError>;
    async fn finish(
        &self,
        r: &Record,
        terminal: &Terminal,
        phase: Phase,
        receipt: &str,
        actor: &str,
    ) -> Result<(), ApiError>;
}

/// Storage errors roll back; policy refusals can commit a preceding durable
/// fence transition. Never commit on an arbitrary SQL error.
pub(in crate::api) enum Failure {
    Storage(ApiError),
    Refused(ApiError),
}
impl From<ApiError> for Failure {
    fn from(value: ApiError) -> Self {
        Self::Storage(value)
    }
}
impl Failure {
    pub(in crate::api) fn error(self) -> ApiError {
        match self {
            Self::Storage(e) | Self::Refused(e) => e,
        }
    }
}
type Step<T> = Result<T, Failure>;
fn refused(error: ApiError) -> Failure {
    Failure::Refused(error)
}
fn conflict() -> Failure {
    refused(ApiError::conflict("one-shot service operation conflict"))
}
fn invalid() -> Failure {
    refused(ApiError::bad("invalid one-shot service operation"))
}
fn forbidden() -> Failure {
    refused(ApiError::forbidden())
}
async fn current(tx: &impl Tx) -> Step<String> {
    tx.active_epoch().await?.ok_or_else(|| {
        refused(ApiError(
            axum::http::StatusCode::SERVICE_UNAVAILABLE,
            "service operation epoch not active",
        ))
    })
}
async fn settle(tx: &impl Tx, mut r: Record, epoch: &str, now: i64) -> Step<Record> {
    if r.terminal.is_some() {
        return Ok(r);
    }
    let reason = if r.epoch != epoch {
        Some(Fence::EpochClosed)
    } else if now < r.created_at || r.issue.is_some_and(|i| now < i.issued_at) {
        Some(Fence::ClockRegressed)
    } else if tx.active_key(&r.device, &r.group).await?.as_deref() != Some(r.credential.as_slice())
    {
        Some(Fence::CredentialInactive)
    } else if r.issue.is_some_and(|i| now >= i.deadline) {
        Some(Fence::LeaseExpired)
    } else {
        None
    };
    if let Some(reason) = reason {
        let at = now
            .max(r.created_at)
            .max(r.issue.map_or(0, |i| i.issued_at));
        let terminal = Terminal {
            at,
            receipt: Receipt::Fence { reason },
        };
        let phase = if r.issue.is_none() {
            Phase::Denied
        } else {
            Phase::Uncertain
        };
        tx.finish(
            &r,
            &terminal,
            phase,
            &json(&terminal.receipt)?,
            "service-control",
        )
        .await?;
        r.terminal = Some(terminal);
    }
    Ok(r)
}
pub(in crate::api) async fn activate(tx: &impl Tx, epoch: &str, now: i64) -> Step<()> {
    if !id_valid(epoch) || now < 0 {
        return Err(invalid());
    }
    if tx.active_epoch().await?.as_deref() != Some(epoch) {
        if tx.epoch_exists(epoch).await? {
            return Err(conflict());
        }
        tx.activate_epoch(epoch, now).await?;
    }
    for row in tx.pending(None).await? {
        settle(tx, row, epoch, now).await?;
    }
    Ok(())
}
pub(in crate::api) async fn enqueue(
    tx: &impl Tx,
    id: &str,
    device: &str,
    group: &str,
    command: &Command,
    now: i64,
) -> Step<Record> {
    if !id_valid(id) || !valid_id(device) || !valid_id(group) || !command.valid() || now < 0 {
        return Err(invalid());
    }
    let epoch = current(tx).await?;
    if let Some(existing) = tx.read(id).await? {
        let row = settle(tx, existing, &epoch, now).await?;
        if row.epoch != epoch
            || row.device != device
            || row.group != group
            || row.command != *command
            || tx.active_key(device, group).await?.as_deref() != Some(row.credential.as_slice())
        {
            return Err(conflict());
        }
        return Ok(row);
    }
    let credential = tx
        .active_key(device, group)
        .await?
        .filter(|k| k.len() == 32)
        .ok_or_else(forbidden)?;
    for pending in tx.pending(Some(device)).await? {
        let p = settle(tx, pending, &epoch, now).await?;
        if p.terminal.is_none() {
            return Err(conflict());
        }
    }
    // Until a separately designed reconciliation exists, any uncertain
    // historical operation fences that entire device, including a new ID.
    if tx.has_uncertain(device).await? {
        return Err(conflict());
    }
    let record = Record {
        id: id.into(),
        epoch,
        device: device.into(),
        group: group.into(),
        credential,
        command: command.clone(),
        created_at: now,
        issue: None,
        terminal: None,
    };
    tx.create(&record, &json(command)?).await?;
    Ok(record)
}
pub(in crate::api) async fn inspect(tx: &impl Tx, id: &str, now: i64) -> Step<Record> {
    let epoch = current(tx).await?;
    let row = tx
        .read(id)
        .await?
        .ok_or_else(|| refused(ApiError::missing()))?;
    settle(tx, row, &epoch, now).await
}
pub(in crate::api) async fn issue(
    tx: &impl Tx,
    id: &str,
    agent: &TaskAgent<'_>,
    now: i64,
) -> Step<Option<Assignment>> {
    let epoch = current(tx).await?;
    let existing = tx
        .read(id)
        .await?
        .ok_or_else(|| refused(ApiError::missing()))?;
    if existing.device != agent.device || existing.group != agent.group {
        return Err(forbidden());
    }
    let r = settle(tx, existing, &epoch, now).await?;
    if !r.authentic(
        agent,
        &epoch,
        tx.active_key(agent.device, agent.group).await?.as_deref(),
    ) {
        return Err(forbidden());
    }
    if r.issue.is_some() || r.terminal.is_some() {
        return Ok(None);
    }
    if tx.has_uncertain(&r.device).await? {
        return Err(conflict());
    }
    let issue = Issue {
        issued_at: now,
        deadline: now.checked_add(LEASE_SECONDS).ok_or_else(invalid)?,
    };
    tx.issue(&r, issue).await?;
    Ok(Some(Assignment {
        id: r.id,
        epoch: r.epoch,
        device: r.device,
        group: r.group,
        command: r.command,
        issue,
    }))
}
pub(in crate::api) async fn accept(
    tx: &impl Tx,
    agent: &TaskAgent<'_>,
    input: &ReceiptInput,
    now: i64,
) -> Step<Record> {
    if !id_valid(&input.id) || !id_valid(&input.epoch) {
        return Err(invalid());
    }
    let epoch = current(tx).await?;
    let existing = tx
        .read(&input.id)
        .await?
        .ok_or_else(|| refused(ApiError::missing()))?;
    if existing.device != agent.device || existing.group != agent.group {
        return Err(forbidden());
    }
    let mut r = settle(tx, existing, &epoch, now).await?;
    if !r.authentic(
        agent,
        &epoch,
        tx.active_key(agent.device, agent.group).await?.as_deref(),
    ) {
        return Err(forbidden());
    }
    let Some(issued) = r.issue else {
        return Err(conflict());
    };
    if input.epoch != epoch
        || input.issued_at != issued.issued_at
        || input.deadline != issued.deadline
        || now < issued.issued_at
        || now >= issued.deadline
    {
        return Err(conflict());
    }
    if matches!(&input.report,Report::Applied{after} if !r.command.confirms(after)) {
        return Err(invalid());
    }
    let receipt = Receipt::Agent {
        report: input.report.clone(),
    };
    if let Some(prior) = r.terminal.as_ref() {
        if prior.receipt == receipt {
            return Ok(r);
        }
        return Err(conflict());
    }
    let phase = match input.report {
        Report::Applied { .. } => Phase::Applied,
        Report::Denied { .. } => Phase::Denied,
        Report::Uncertain => Phase::Uncertain,
    };
    let terminal = Terminal { at: now, receipt };
    tx.finish(
        &r,
        &terminal,
        phase,
        &json(&terminal.receipt)?,
        &format!("agent/{}", agent.device),
    )
    .await?;
    r.terminal = Some(terminal);
    Ok(r)
}

#[cfg(feature = "postgres-storage")]
pub(in crate::api) mod pg;
pub(in crate::api) mod sqlite;

#[cfg(test)]
mod tests;
