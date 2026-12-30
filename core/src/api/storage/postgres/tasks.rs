use super::*;
use crate::tasks::claim::{prepare_claim, ClaimBlock};

impl From<Error> for TaskError {
    fn from(error: Error) -> Self {
        Self::Pg(error)
    }
}

const DB_TIME: &str = "SELECT floor(extract(epoch FROM clock_timestamp()))::bigint";

async fn begin_task<'a>(
    db: &'a mut Client,
    agent: &TaskAgent<'_>,
) -> Result<Transaction<'a>, TaskError> {
    let tx = db.transaction().await?;
    tx.query_one(WRITER_GATE, &[]).await?;
    let active = tx
        .query_one(
            "SELECT EXISTS(
                SELECT 1 FROM identities i JOIN devices d ON d.id=i.id AND d.group_id=i.group_id
                WHERE i.digest=$1 AND i.role='agent' AND i.id=$2 AND i.group_id=$3
                  AND NOT EXISTS (SELECT 1 FROM revoked_agent_keys r WHERE r.digest=i.digest)
             )",
            &[&agent.credential, &agent.device, &agent.group],
        )
        .await?
        .try_get::<_, bool>(0)?;
    if !active {
        return Err(TaskError::InactiveKey);
    }
    Ok(tx)
}

async fn heartbeat(
    tx: &Transaction<'_>,
    agent: &TaskAgent<'_>,
    now: i64,
    force: bool,
) -> Result<(), Error> {
    let cutoff = now.saturating_sub(super::super::IDLE_HEARTBEAT_SECONDS);
    tx.execute(
        "UPDATE devices SET last_seen_at=$1 WHERE id=$2 AND group_id=$3
         AND ($4 OR last_seen_at IS NULL OR last_seen_at<=$5 OR last_seen_at>$1)",
        &[&now, &agent.device, &agent.group, &force, &cutoff],
    )
    .await?;
    Ok(())
}

async fn finish_idle_claim(
    tx: Transaction<'_>,
    agent: &TaskAgent<'_>,
    now: i64,
) -> Result<Option<Assignment>, TaskError> {
    heartbeat(&tx, agent, now, false).await?;
    tx.commit().await?;
    Ok(None)
}

async fn audit(
    tx: &Transaction<'_>,
    agent: &TaskAgent<'_>,
    kind: &str,
    id: i64,
    attempt: i64,
) -> Result<(), Error> {
    tx.execute(
        "INSERT INTO events(group_id,actor,event,object,attempt) VALUES ($1,$2,$3,$4,$5)",
        &[
            &agent.group,
            &agent.audit_actor,
            &kind,
            &id.to_string(),
            &attempt,
        ],
    )
    .await?;
    Ok(())
}

#[cfg(test)]
pub(in crate::api) async fn claim_task(
    db: &mut Client,
    agent: TaskAgent<'_>,
) -> Result<Option<Assignment>, TaskError> {
    claim_task_capable(
        db,
        agent,
        ClaimCapabilities::default(),
        &ModuleClaimPolicy::new(None),
    )
    .await
}
pub(in crate::api) async fn claim_task_capable(
    db: &mut Client,
    agent: TaskAgent<'_>,
    capabilities: ClaimCapabilities,
    policy: &ModuleClaimPolicy<'_>,
) -> Result<Option<Assignment>, TaskError> {
    let tx = begin_task(db, &agent).await?;
    let now: i64 = tx.query_one(DB_TIME, &[]).await?.try_get(0)?;
    // The existing (device_id,status,id) index supports each ordered status
    // branch. Filter the batch group INSIDE each branch, before its limit:
    // the global oldest authorized queued/leased row is the oldest of those
    // two candidates. A live older lease still blocks newer queued work.
    let next = tx
        .query_opt(
            "SELECT id,attempt,lease_until,action FROM (
                (SELECT t.id,t.attempt,t.lease_until,b.action
                 FROM tasks t JOIN batches b ON b.id=t.batch_id
                 WHERE t.device_id=$1 AND b.group_id=$2 AND t.status='queued'
                 ORDER BY t.id LIMIT 1)
                UNION ALL
                (SELECT t.id,t.attempt,t.lease_until,b.action
                 FROM tasks t JOIN batches b ON b.id=t.batch_id
                 WHERE t.device_id=$1 AND b.group_id=$2 AND t.status='leased'
                 ORDER BY t.id LIMIT 1)
            ) AS candidates ORDER BY id LIMIT 1",
            &[&agent.device, &agent.group],
        )
        .await?;
    let Some(row) = next else {
        return finish_idle_claim(tx, &agent, now).await;
    };
    let previous_lease: Option<i64> = row.try_get(2)?;
    if previous_lease.is_some_and(|until| until > now) {
        return finish_idle_claim(tx, &agent, now).await;
    }
    let id: i64 = row.try_get(0)?;
    let previous_attempt: i64 = row.try_get(1)?;
    if previous_attempt>0 && tx.query_one("SELECT max(version)>=3 FROM stratum_schema_migrations",&[]).await?.try_get::<_,bool>(0)?
        && tx.query_one("SELECT EXISTS(SELECT 1 FROM rollout_stages s JOIN rollout_plans p ON p.id=s.rollout_id JOIN tasks t ON t.batch_id=s.batch_id WHERE t.id=$1 AND p.phase='stopped')",&[&id]).await?.try_get::<_,bool>(0)? {
        return finish_idle_claim(tx, &agent, now).await;
    }

    let action: Action = serde_json::from_str(row.try_get(3)?)?;
    let prepared = match prepare_claim(
        id,
        previous_attempt,
        now,
        agent.device,
        action,
        capabilities,
        policy,
    ) {
        Ok(prepared) => prepared,
        Err(ClaimBlock::Idle) => return finish_idle_claim(tx, &agent, now).await,
        Err(ClaimBlock::TrustDenied) => {
            tx.execute(
                "UPDATE tasks SET status='failed',detail=$1,lease_until=NULL WHERE id=$2",
                &[&MODULE_TRUST_DENIED, &id],
            )
            .await?;
            tx.execute(
                "INSERT INTO events(group_id,actor,event,object,attempt) VALUES ($1,$2,$3,$4,$5)",
                &[
                    &agent.group,
                    &MODULE_TRUST_ACTOR,
                    &MODULE_TRUST_EVENT,
                    &id.to_string(),
                    &previous_attempt,
                ],
            )
            .await?;
            heartbeat(&tx, &agent, now, true).await?;
            tx.commit().await?;
            return Ok(None);
        }
        Err(ClaimBlock::MissingSnapshotTarget) => return Err(TaskError::MissingSnapshotTarget),
        Err(ClaimBlock::AttemptOverflow) => return Err(TaskError::AttemptOverflow),
    };
    let assignment = prepared.assignment;
    let attempt = assignment.attempt;
    let lease_until = assignment.lease_until;
    heartbeat(&tx, &agent, now, true).await?;
    tx.execute(
        "UPDATE tasks SET status='leased',attempt=$1,lease_until=$2 WHERE id=$3",
        &[&attempt, &lease_until, &id],
    )
    .await?;
    audit(&tx, &agent, "task.leased", id, attempt).await?;
    if prepared.artifact_retry_audit {
        audit(
            &tx,
            &agent,
            super::super::ARTIFACT_RETRY_LEASE_EVENT,
            id,
            attempt,
        )
        .await?;
    }
    tx.commit().await?;
    Ok(Some(assignment))
}

#[cfg(test)]
pub(in crate::api) async fn report_task(
    db: &mut Client,
    agent: TaskAgent<'_>,
    id: i64,
    input: Report,
) -> Result<(), TaskError> {
    report_task_verified(db, agent, id, input, true).await
}
pub(in crate::api) async fn report_task_verified(
    db: &mut Client,
    agent: TaskAgent<'_>,
    id: i64,
    input: Report,
    secure_transport: bool,
) -> Result<(), TaskError> {
    let tx = begin_task(db, &agent).await?;
    let now: i64 = tx.query_one(DB_TIME, &[]).await?.try_get(0)?;
    let row = tx
        .query_opt(
            "SELECT t.status,t.attempt,t.detail,t.lease_until,b.action FROM tasks t
         JOIN batches b ON b.id=t.batch_id
         WHERE t.id=$1 AND t.device_id=$2 AND b.group_id=$3",
            &[&id, &agent.device, &agent.group],
        )
        .await?
        .ok_or(TaskError::Missing)?;
    let status: &str = row.try_get(0)?;
    let attempt: i64 = row.try_get(1)?;
    let detail: Option<&str> = row.try_get(2)?;
    let expiry: Option<i64> = row.try_get(3)?;
    use crate::tasks::report::{decide, Decision, ReportSnapshot};
    let kind = match decide(
        ReportSnapshot {
            status,
            attempt,
            detail,
            lease_live: expiry.is_some_and(|until| until > now),
            payload: row.try_get::<_, &str>(4)?,
        },
        &input,
        secure_transport,
    )? {
        Decision::Replay => {
            tx.rollback().await?;
            return Ok(());
        }
        Decision::Commit { audit_event } => audit_event,
    };
    let outcome = input.outcome.as_str();
    tx.execute(
        "UPDATE tasks SET status=$1,detail=$2,lease_until=NULL WHERE id=$3",
        &[&outcome, &input.detail, &id],
    )
    .await?;
    heartbeat(&tx, &agent, now, true).await?;
    audit(&tx, &agent, kind, id, attempt).await?;
    tx.commit().await?;
    Ok(())
}

#[cfg(test)]
pub(super) mod tests;
