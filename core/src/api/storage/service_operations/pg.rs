//! PostgreSQL writer-gated V7 one-shot repository.
use super::*;
use crate::api::storage::postgres::WRITER_GATE;
use tokio_postgres::{Client, Transaction};

struct Pg<'a>(&'a Transaction<'a>);
pub(in crate::api) fn raw(row: tokio_postgres::Row) -> Result<Raw, tokio_postgres::Error> {
    Ok(Raw {
        id: row.try_get(0)?,
        epoch: row.try_get(1)?,
        device: row.try_get(2)?,
        group: row.try_get(3)?,
        credential: row.try_get(4)?,
        request: row.try_get(5)?,
        created_at: row.try_get(6)?,
        issued_at: row.try_get(7)?,
        deadline: row.try_get(8)?,
        terminal_at: row.try_get(9)?,
        outcome: row.try_get(10)?,
        receipt: row.try_get(11)?,
    })
}
async fn event(tx: &Transaction<'_>, r: &Record, actor: &str, event: &str) -> Result<(), ApiError> {
    tx.execute(
        "INSERT INTO events(group_id,actor,event,object) VALUES($1,$2,$3,$4)",
        &[&r.group, &actor, &event, &r.id],
    )
    .await?;
    Ok(())
}
impl Tx for Pg<'_> {
    async fn active_epoch(&self) -> Result<Option<String>, ApiError> {
        let rows = self
            .0
            .query(
                "SELECT id FROM service_operation_epochs WHERE closed_at IS NULL LIMIT 2",
                &[],
            )
            .await?;
        if rows.len() > 1 {
            return Err(corrupted());
        }
        Ok(rows.first().map(|r| r.try_get(0)).transpose()?)
    }
    async fn epoch_exists(&self, id: &str) -> Result<bool, ApiError> {
        Ok(self
            .0
            .query_one(
                "SELECT EXISTS(SELECT 1 FROM service_operation_epochs WHERE id=$1)",
                &[&id],
            )
            .await?
            .try_get(0)?)
    }
    async fn activate_epoch(&self, id: &str, now: i64) -> Result<(), ApiError> {
        self.0
            .execute(
                "UPDATE service_operation_epochs SET closed_at=$1 WHERE closed_at IS NULL",
                &[&now],
            )
            .await?;
        self.0
            .execute(
                "INSERT INTO service_operation_epochs(id,started_at) VALUES($1,$2)",
                &[&id, &now],
            )
            .await?;
        Ok(())
    }
    async fn active_key(&self, device: &str, group: &str) -> Result<Option<Vec<u8>>, ApiError> {
        let rows = self.0.query(ACTIVE_KEY, &[&device, &group]).await?;
        if rows.len() != 1 {
            return Ok(None);
        }
        let key: Vec<u8> = rows[0].try_get(0)?;
        Ok(Some(key).filter(|k| k.len() == 32))
    }
    async fn read(&self, id: &str) -> Result<Option<Record>, ApiError> {
        let row = self
            .0
            .query_opt(&format!("{SELECT} WHERE o.id=$1"), &[&id])
            .await?;
        row.map(|r| raw(r).map_err(ApiError::from).and_then(Raw::decode))
            .transpose()
    }
    async fn pending(&self, device: Option<&str>) -> Result<Vec<Record>, ApiError> {
        self.0.query(&format!("{SELECT} WHERE r.operation_id IS NULL AND ($1::text IS NULL OR o.device_id=$1) ORDER BY o.id"),&[&device]).await?
            .into_iter().map(|r|raw(r).map_err(ApiError::from).and_then(Raw::decode)).collect()
    }
    async fn has_uncertain(&self, device: &str) -> Result<bool, ApiError> {
        Ok(self.0.query_one("SELECT EXISTS(SELECT 1 FROM service_operations o JOIN service_operation_results r ON r.operation_id=o.id WHERE o.device_id=$1 AND r.outcome='uncertain')",&[&device]).await?.try_get(0)?)
    }
    async fn create(&self, r: &Record, request: &str) -> Result<(), ApiError> {
        self.0.execute("INSERT INTO service_operations(id,epoch,device_id,group_id,credential,request,created_at) VALUES($1,$2,$3,$4,$5,$6,$7)",
            &[&r.id,&r.epoch,&r.device,&r.group,&r.credential,&request,&r.created_at]).await?;
        event(self.0, r, "admin", "service.queued").await
    }
    async fn issue(&self, r: &Record, issue: Issue) -> Result<(), ApiError> {
        let n=self.0.execute("INSERT INTO service_operation_issues(operation_id,issued_at,deadline) SELECT $1,$2,$3 WHERE NOT EXISTS(SELECT 1 FROM service_operation_results WHERE operation_id=$1)",
            &[&r.id,&issue.issued_at,&issue.deadline]).await?;
        if n != 1 {
            return Err(corrupted());
        }
        event(self.0, r, &format!("agent/{}", r.device), "service.issued").await
    }
    async fn finish(
        &self,
        r: &Record,
        terminal: &Terminal,
        phase: Phase,
        receipt: &str,
        actor: &str,
    ) -> Result<(), ApiError> {
        self.0.execute("INSERT INTO service_operation_results(operation_id,issued_at,deadline,terminal_at,outcome,receipt) VALUES($1,$2,$3,$4,$5,$6)",
            &[&r.id,&r.issue.map(|i|i.issued_at),&r.issue.map(|i|i.deadline),&terminal.at,&phase.token(),&receipt]).await?;
        event(self.0, r, actor, &format!("service.{}", phase.token())).await
    }
}
async fn begin(db: &mut Client) -> Result<(Transaction<'_>, i64), ApiError> {
    let tx = db.transaction().await?;
    tx.query_one(WRITER_GATE, &[]).await?;
    if tx
        .query_one("SELECT max(version) FROM stratum_schema_migrations", &[])
        .await?
        .try_get::<_, Option<i32>>(0)?
        != Some(7)
    {
        return Err(ApiError(
            axum::http::StatusCode::SERVICE_UNAVAILABLE,
            "service operation storage v7 required",
        ));
    }
    let now = tx
        .query_one(
            "SELECT floor(extract(epoch FROM clock_timestamp()))::bigint",
            &[],
        )
        .await?
        .try_get(0)?;
    Ok((tx, now))
}
async fn complete<T>(tx: Transaction<'_>, result: Step<T>) -> Result<T, ApiError> {
    match result {
        Err(Failure::Storage(error)) => Err(error),
        other => {
            tx.commit().await?;
            other.map_err(Failure::error)
        }
    }
}
pub(in crate::api) async fn activate_epoch(db: &mut Client, epoch: &str) -> Result<(), ApiError> {
    let (tx, now) = begin(db).await?;
    let result = activate(&Pg(&tx), epoch, now).await;
    complete(tx, result).await
}
#[cfg(test)]
pub(in crate::api) async fn enqueue_operation(
    db: &mut Client,
    id: &str,
    device: &str,
    group: &str,
    command: &Command,
) -> Result<Record, ApiError> {
    let (tx, now) = begin(db).await?;
    let result = enqueue(&Pg(&tx), id, device, group, command, now).await;
    complete(tx, result).await
}
pub(in crate::api) async fn enqueue_operation_pinned(
    db: &mut Client,
    epoch: &str,
    id: &str,
    device: &str,
    group: &str,
    command: &Command,
) -> Result<Record, ApiError> {
    let (tx, now) = begin(db).await?;
    if Pg(&tx).active_epoch().await?.as_deref() != Some(epoch) {
        return Err(ApiError::conflict("service operation epoch changed"));
    }
    let result = enqueue(&Pg(&tx), id, device, group, command, now).await;
    complete(tx, result).await
}
#[cfg(test)]
pub(in crate::api) async fn inspect_operation(
    db: &mut Client,
    id: &str,
) -> Result<Record, ApiError> {
    let (tx, now) = begin(db).await?;
    let result = inspect(&Pg(&tx), id, now).await;
    complete(tx, result).await
}
pub(in crate::api) async fn inspect_operation_pinned(
    db: &mut Client,
    epoch: &str,
    id: &str,
) -> Result<Record, ApiError> {
    let (tx, now) = begin(db).await?;
    if Pg(&tx).active_epoch().await?.as_deref() != Some(epoch) {
        return Err(ApiError::conflict("service operation epoch changed"));
    }
    let result = inspect(&Pg(&tx), id, now).await;
    complete(tx, result).await
}
#[cfg(test)]
pub(in crate::api) async fn issue_operation(
    db: &mut Client,
    id: &str,
    agent: &TaskAgent<'_>,
) -> Result<Option<Assignment>, ApiError> {
    let (tx, now) = begin(db).await?;
    let result = issue(&Pg(&tx), id, agent, now).await;
    complete(tx, result).await
}
pub(in crate::api) async fn issue_operation_pinned(
    db: &mut Client,
    epoch: &str,
    id: &str,
    agent: &TaskAgent<'_>,
) -> Result<Option<Assignment>, ApiError> {
    let (tx, now) = begin(db).await?;
    if Pg(&tx).active_epoch().await?.as_deref() != Some(epoch) {
        return Err(ApiError::conflict("service operation epoch changed"));
    }
    let result = issue(&Pg(&tx), id, agent, now).await;
    complete(tx, result).await
}
#[cfg(test)]
pub(in crate::api) async fn accept_receipt(
    db: &mut Client,
    agent: &TaskAgent<'_>,
    receipt: &ReceiptInput,
) -> Result<Record, ApiError> {
    let (tx, now) = begin(db).await?;
    let result = accept(&Pg(&tx), agent, receipt, now).await;
    complete(tx, result).await
}
pub(in crate::api) async fn accept_receipt_pinned(
    db: &mut Client,
    epoch: &str,
    agent: &TaskAgent<'_>,
    receipt: &ReceiptInput,
) -> Result<Record, ApiError> {
    let (tx, now) = begin(db).await?;
    if Pg(&tx).active_epoch().await?.as_deref() != Some(epoch) {
        return Err(ApiError::conflict("service operation epoch changed"));
    }
    let result = accept(&Pg(&tx), agent, receipt, now).await;
    complete(tx, result).await
}
