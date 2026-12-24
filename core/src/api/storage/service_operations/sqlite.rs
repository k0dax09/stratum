//! SQLite write transactions for the opt-in V7 repository.
use super::*;
use rusqlite::{params, Connection, OptionalExtension, Transaction, TransactionBehavior};

struct Sqlite<'a>(&'a Transaction<'a>);
pub(in crate::api) fn raw(row: &rusqlite::Row<'_>) -> rusqlite::Result<Raw> {
    Ok(Raw {
        id: row.get(0)?,
        epoch: row.get(1)?,
        device: row.get(2)?,
        group: row.get(3)?,
        credential: row.get(4)?,
        request: row.get(5)?,
        created_at: row.get(6)?,
        issued_at: row.get(7)?,
        deadline: row.get(8)?,
        terminal_at: row.get(9)?,
        outcome: row.get(10)?,
        receipt: row.get(11)?,
    })
}
impl Tx for Sqlite<'_> {
    async fn active_epoch(&self) -> Result<Option<String>, ApiError> {
        let mut stmt = self
            .0
            .prepare("SELECT id FROM service_operation_epochs WHERE closed_at IS NULL LIMIT 2")?;
        let ids = stmt
            .query_map([], |r| r.get::<_, String>(0))?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        if ids.len() > 1 {
            return Err(corrupted());
        }
        Ok(ids.into_iter().next())
    }
    async fn epoch_exists(&self, id: &str) -> Result<bool, ApiError> {
        Ok(self.0.query_row(
            "SELECT EXISTS(SELECT 1 FROM service_operation_epochs WHERE id=$1)",
            [id],
            |r| r.get(0),
        )?)
    }
    async fn activate_epoch(&self, id: &str, now: i64) -> Result<(), ApiError> {
        self.0.execute(
            "UPDATE service_operation_epochs SET closed_at=$1 WHERE closed_at IS NULL",
            [now],
        )?;
        self.0.execute(
            "INSERT INTO service_operation_epochs(id,started_at) VALUES($1,$2)",
            params![id, now],
        )?;
        Ok(())
    }
    async fn active_key(&self, device: &str, group: &str) -> Result<Option<Vec<u8>>, ApiError> {
        let mut stmt = self.0.prepare(ACTIVE_KEY)?;
        let keys = stmt
            .query_map(params![device, group], |r| r.get::<_, Vec<u8>>(0))?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(if keys.len() == 1 {
            keys.into_iter().next().filter(|k| k.len() == 32)
        } else {
            None
        })
    }
    async fn read(&self, id: &str) -> Result<Option<Record>, ApiError> {
        let row = self
            .0
            .query_row(&format!("{SELECT} WHERE o.id=$1"), [id], raw)
            .optional()?;
        row.map(Raw::decode).transpose()
    }
    async fn pending(&self, device: Option<&str>) -> Result<Vec<Record>, ApiError> {
        let mut stmt=self.0.prepare(&format!("{SELECT} WHERE r.operation_id IS NULL AND ($1 IS NULL OR o.device_id=$1) ORDER BY o.id"))?;
        let rows = stmt
            .query_map([device], raw)?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        rows.into_iter().map(Raw::decode).collect()
    }
    async fn has_uncertain(&self, device: &str) -> Result<bool, ApiError> {
        Ok(self.0.query_row("SELECT EXISTS(SELECT 1 FROM service_operations o JOIN service_operation_results r ON r.operation_id=o.id WHERE o.device_id=$1 AND r.outcome='uncertain')",[device],|r|r.get(0))?)
    }
    async fn create(&self, r: &Record, request: &str) -> Result<(), ApiError> {
        self.0.execute("INSERT INTO service_operations(id,epoch,device_id,group_id,credential,request,created_at) VALUES($1,$2,$3,$4,$5,$6,$7)",
            params![r.id,r.epoch,r.device,r.group,r.credential,request,r.created_at])?;
        super::super::write_event(self.0, &r.group, "admin", "service.queued", &r.id, None)?;
        Ok(())
    }
    async fn issue(&self, r: &Record, issue: Issue) -> Result<(), ApiError> {
        let n=self.0.execute("INSERT INTO service_operation_issues(operation_id,issued_at,deadline) SELECT $1,$2,$3 WHERE NOT EXISTS(SELECT 1 FROM service_operation_results WHERE operation_id=$1)",
            params![r.id,issue.issued_at,issue.deadline])?;
        if n != 1 {
            return Err(corrupted());
        }
        super::super::write_event(
            self.0,
            &r.group,
            &format!("agent/{}", r.device),
            "service.issued",
            &r.id,
            None,
        )?;
        Ok(())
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
            params![r.id,r.issue.map(|i|i.issued_at),r.issue.map(|i|i.deadline),terminal.at,phase.token(),receipt])?;
        super::super::write_event(
            self.0,
            &r.group,
            actor,
            &format!("service.{}", phase.token()),
            &r.id,
            None,
        )?;
        Ok(())
    }
}
fn begin(db: &mut Connection) -> Result<(Transaction<'_>, i64), ApiError> {
    let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
    if tx.query_row("PRAGMA user_version", [], |r| r.get::<_, i64>(0))? != 7 {
        return Err(ApiError(
            axum::http::StatusCode::SERVICE_UNAVAILABLE,
            "service operation storage v7 required",
        ));
    }
    let now = tx.query_row("SELECT unixepoch()", [], |r| r.get(0))?;
    Ok((tx, now))
}
fn complete<T>(tx: Transaction<'_>, result: Step<T>) -> Result<T, ApiError> {
    match result {
        Err(Failure::Storage(error)) => Err(error),
        other => {
            tx.commit()?;
            other.map_err(Failure::error)
        }
    }
}
pub(in crate::api) async fn activate_epoch(
    db: &mut Connection,
    epoch: &str,
) -> Result<(), ApiError> {
    let (tx, now) = begin(db)?;
    let result = activate(&Sqlite(&tx), epoch, now).await;
    complete(tx, result)
}
#[cfg(test)]
pub(in crate::api) async fn enqueue_operation(
    db: &mut Connection,
    id: &str,
    device: &str,
    group: &str,
    command: &Command,
) -> Result<Record, ApiError> {
    let (tx, now) = begin(db)?;
    let result = enqueue(&Sqlite(&tx), id, device, group, command, now).await;
    complete(tx, result)
}
pub(in crate::api) async fn enqueue_operation_pinned(
    db: &mut Connection,
    epoch: &str,
    id: &str,
    device: &str,
    group: &str,
    command: &Command,
) -> Result<Record, ApiError> {
    let (tx, now) = begin(db)?;
    if Sqlite(&tx).active_epoch().await?.as_deref() != Some(epoch) {
        return Err(ApiError::conflict("service operation epoch changed"));
    }
    let result = enqueue(&Sqlite(&tx), id, device, group, command, now).await;
    complete(tx, result)
}
#[cfg(test)]
pub(in crate::api) async fn inspect_operation(
    db: &mut Connection,
    id: &str,
) -> Result<Record, ApiError> {
    let (tx, now) = begin(db)?;
    let result = inspect(&Sqlite(&tx), id, now).await;
    complete(tx, result)
}
pub(in crate::api) async fn inspect_operation_pinned(
    db: &mut Connection,
    epoch: &str,
    id: &str,
) -> Result<Record, ApiError> {
    let (tx, now) = begin(db)?;
    if Sqlite(&tx).active_epoch().await?.as_deref() != Some(epoch) {
        return Err(ApiError::conflict("service operation epoch changed"));
    }
    let result = inspect(&Sqlite(&tx), id, now).await;
    complete(tx, result)
}
#[cfg(test)]
pub(in crate::api) async fn issue_operation(
    db: &mut Connection,
    id: &str,
    agent: &TaskAgent<'_>,
) -> Result<Option<Assignment>, ApiError> {
    let (tx, now) = begin(db)?;
    let result = issue(&Sqlite(&tx), id, agent, now).await;
    complete(tx, result)
}
pub(in crate::api) async fn issue_operation_pinned(
    db: &mut Connection,
    epoch: &str,
    id: &str,
    agent: &TaskAgent<'_>,
) -> Result<Option<Assignment>, ApiError> {
    let (tx, now) = begin(db)?;
    if Sqlite(&tx).active_epoch().await?.as_deref() != Some(epoch) {
        return Err(ApiError::conflict("service operation epoch changed"));
    }
    let result = issue(&Sqlite(&tx), id, agent, now).await;
    complete(tx, result)
}
#[cfg(test)]
pub(in crate::api) async fn accept_receipt(
    db: &mut Connection,
    agent: &TaskAgent<'_>,
    receipt: &ReceiptInput,
) -> Result<Record, ApiError> {
    let (tx, now) = begin(db)?;
    let result = accept(&Sqlite(&tx), agent, receipt, now).await;
    complete(tx, result)
}
pub(in crate::api) async fn accept_receipt_pinned(
    db: &mut Connection,
    epoch: &str,
    agent: &TaskAgent<'_>,
    receipt: &ReceiptInput,
) -> Result<Record, ApiError> {
    let (tx, now) = begin(db)?;
    if Sqlite(&tx).active_epoch().await?.as_deref() != Some(epoch) {
        return Err(ApiError::conflict("service operation epoch changed"));
    }
    let result = accept(&Sqlite(&tx), agent, receipt, now).await;
    complete(tx, result)
}
