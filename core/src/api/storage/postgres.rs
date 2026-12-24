//! PostgreSQL v1 implementation of server storage.
//! HTTP authorization, validation and JSON interpretation belong to the API.
use super::{
    lease_seconds, ClaimCapabilities, DeviceCard, DeviceSummary, ModuleClaimPolicy,
    ModuleObservationRow, PolicyObservationRow, ScopedIdentity, TaskAgent, TaskError,
    MODULE_TRUST_ACTOR, MODULE_TRUST_DENIED, MODULE_TRUST_EVENT,
};
use crate::contract::{Action, Assignment, Report};
use tokio_postgres::{Client, Error, Transaction};

pub(in crate::api) async fn active_identity(
    db: &Client,
    digest: &[u8],
) -> Result<Option<ScopedIdentity>, Error> {
    db.query_opt(
        "SELECT id, role, group_id FROM identities i WHERE digest=$1
         AND NOT EXISTS (SELECT 1 FROM revoked_agent_keys r WHERE r.digest=i.digest)",
        &[&digest],
    )
    .await?
    .map(|row| {
        Ok(ScopedIdentity {
            id: row.try_get(0)?,
            role: row.try_get(1)?,
            group: row.try_get(2)?,
        })
    })
    .transpose()
}

pub(in crate::api) async fn list_groups(db: &Client) -> Result<Vec<String>, Error> {
    db.query("SELECT id FROM groups ORDER BY id", &[])
        .await?
        .into_iter()
        .map(|row| row.try_get(0))
        .collect()
}

pub(in crate::api) async fn list_devices(
    db: &Client,
    group: &str,
) -> Result<Option<Vec<DeviceSummary>>, Error> {
    // One snapshot distinguishes missing group from an existing empty group.
    let rows = db
        .query(
            "SELECT d.id, d.last_seen_at
             FROM groups g LEFT JOIN devices d ON d.group_id=g.id
             WHERE g.id=$1 ORDER BY d.id",
            &[&group],
        )
        .await?;
    if rows.is_empty() {
        return Ok(None);
    }
    let mut devices = Vec::new();
    for row in rows {
        if let Some(id) = row.try_get(0)? {
            devices.push(DeviceSummary {
                id,
                last_seen_at: row.try_get(1)?,
            });
        }
    }
    Ok(Some(devices))
}

pub(in crate::api) async fn policy_observations(
    db: &Client,
    group: &str,
) -> Result<Option<Vec<PolicyObservationRow>>, Error> {
    let rows = db
        .query(
            "SELECT d.id,d.last_seen_at,obs.at,obs.detail
         FROM groups g LEFT JOIN devices d ON d.group_id=g.id
         LEFT JOIN LATERAL (
           SELECT ev.at,tt.detail FROM tasks tt JOIN batches b ON b.id=tt.batch_id
           JOIN events ev ON ev.group_id=b.group_id AND ev.event='task.applied'
               AND ev.actor='agent/' || tt.device_id AND ev.object=CAST(tt.id AS TEXT)
               AND ev.attempt=tt.attempt
           WHERE tt.device_id=d.id AND b.group_id=g.id AND tt.status='applied'
             AND b.action::json ->> 'type'='inventory'
           ORDER BY ev.id DESC LIMIT 1
         ) obs ON true WHERE g.id=$1 ORDER BY d.id",
            &[&group],
        )
        .await?;
    if rows.is_empty() {
        return Ok(None);
    }
    let mut result = Vec::new();
    for row in rows {
        if let Some(id) = row.try_get(0)? {
            result.push(PolicyObservationRow {
                id,
                last_seen_at: row.try_get(1)?,
                received_at: row.try_get(2)?,
                detail: row.try_get(3)?,
            });
        }
    }
    Ok(Some(result))
}

pub(in crate::api) async fn module_observations(
    db: &impl tokio_postgres::GenericClient,
    group: &str,
    module: &str,
    device: Option<&str>,
) -> Result<Option<Vec<ModuleObservationRow>>, Error> {
    let rows = db
        .query(
            include_str!("sql/module_observations.postgres.sql"),
            &[&group, &module, &device],
        )
        .await?;
    if rows.is_empty() {
        return Ok(None);
    }
    let mut result = Vec::new();
    for row in rows {
        if let Some(id) = row.try_get(0)? {
            result.push(ModuleObservationRow {
                id,
                last_seen_at: row.try_get(1)?,
                latest_task_id: row.try_get(2)?,
                latest_task_status: row.try_get(3)?,
                observed_task_id: row.try_get(4)?,
                received_at: row.try_get(5)?,
                action: row.try_get(6)?,
                detail: row.try_get(7)?,
            });
        }
    }
    Ok(Some(result))
}

pub(in crate::api) async fn module_overview(
    db: &mut Client,
    group: &str,
    module: &str,
) -> Result<Option<(Vec<ModuleObservationRow>, i64)>, crate::api::ApiError> {
    use super::MODULE_OVERVIEW_LIMIT;
    use crate::api::ApiError;
    let tx = db
        .build_transaction()
        .isolation_level(tokio_postgres::IsolationLevel::RepeatableRead)
        .read_only(true)
        .start()
        .await?;
    let count: i64 = tx
        .query_one(
            "SELECT count(*) FROM (SELECT id FROM devices WHERE group_id=$1 LIMIT $2) AS bounded",
            &[&group, &(MODULE_OVERVIEW_LIMIT + 1)],
        )
        .await?
        .try_get(0)?;
    if count > MODULE_OVERVIEW_LIMIT {
        return Err(ApiError::conflict(
            "group update overview exceeds 64 devices",
        ));
    }
    let rows = module_observations(&tx, group, module, None).await?;
    if rows.as_ref().is_some_and(|rows| rows.len() as i64 != count) {
        return Err(ApiError::internal("module overview roster mismatch"));
    }
    let now = tx
        .query_one(
            "SELECT floor(extract(epoch FROM clock_timestamp()))::bigint",
            &[],
        )
        .await?
        .try_get::<_, i64>(0)?;
    tx.commit().await?;
    Ok(rows.map(|rows| (rows, now)))
}

pub(in crate::api) async fn device_card(
    db: &impl tokio_postgres::GenericClient,
    id: &str,
    group: &str,
) -> Result<Option<DeviceCard>, Error> {
    db.query_opt(
        "SELECT d.last_seen_at,
           (SELECT t.detail FROM tasks t JOIN batches b ON b.id=t.batch_id
            WHERE t.device_id=d.id AND b.group_id=d.group_id AND t.status='applied'
              AND b.action::json ->> 'type'='os_release' ORDER BY t.id DESC LIMIT 1),
           (SELECT t.detail FROM tasks t JOIN batches b ON b.id=t.batch_id
            WHERE t.device_id=d.id AND b.group_id=d.group_id AND t.status='applied'
              AND b.action::json ->> 'type'='inventory' ORDER BY t.id DESC LIMIT 1)
         FROM devices d WHERE d.id=$1 AND d.group_id=$2",
        &[&id, &group],
    )
    .await?
    .map(|row| {
        Ok(DeviceCard {
            last_seen_at: row.try_get(0)?,
            last_known_os: row.try_get(1)?,
            inventory_detail: row.try_get(2)?,
        })
    })
    .transpose()
}

// Every PostgreSQL writer must share this gate; sequence values alone
// do not establish commit ordering for cursor reads.
pub(super) const WRITER_GATE: &str = "SELECT pg_advisory_xact_lock(821243, 1)";

mod admin;
pub(in crate::api) use admin::{
    create_group, list_events, list_tasks, register_device, register_operator, AdminStorageError,
};
mod catalog;
pub(in crate::api) use catalog::{list_catalog, replace_catalog, CatalogError};
mod credentials;
pub(in crate::api) use credentials::{
    credential_reserved, enroll, issue_invitation, reissue, revoke, CredentialError,
};
mod dispatch;
pub(in crate::api) use dispatch::{
    cancel_batch, dispatch, preview_install, DispatchActor, DispatchError,
};
mod recovery;
mod recovery_health;
pub(in crate::api) use recovery::{
    accept_recovery_proof, inspect_recovery_proof, issue_recovery_challenge, register_recovery_key,
};
pub(in crate::api) use recovery_health::{accept_health_proof, issue_health_challenge};
mod rollout;
pub(in crate::api) use rollout::{
    create_rollout, get_rollout, get_stage, list_rollouts, recovery_view, stop_rollout,
    submit_stage,
};
mod tasks;
#[cfg(test)]
pub(in crate::api) use tasks::{claim_task, report_task};
pub(in crate::api) use tasks::{claim_task_capable, report_task_verified};

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        env, fs,
        os::unix::fs::{FileTypeExt, PermissionsExt},
        path::PathBuf,
    };
    use tokio_postgres::{Config, NoTls};

    #[tokio::test]
    #[ignore = "requires isolated official ALT p11 PostgreSQL 18 socket fixture"]
    async fn postgres_production_reads_match_sqlite_contract() {
        let root = PathBuf::from(env::var_os("STRATUM_PG_FIXTURE_DIR").expect("use run-alt.sh"));
        assert!(root.starts_with("/work") && root.join("stratum-experiment.fixture").is_file());
        assert_eq!(
            fs::read_to_string(root.join("data/PG_VERSION"))
                .unwrap()
                .trim(),
            "18"
        );
        let socket = root.join("socket");
        assert_eq!(
            socket.metadata().unwrap().permissions().mode() & 0o777,
            0o700
        );
        assert!(socket
            .join(".s.PGSQL.5432")
            .metadata()
            .unwrap()
            .file_type()
            .is_socket());
        let (mut db, io) = Config::new()
            .host_path(socket)
            .port(5432)
            .user("stratum_experiment")
            .dbname("stratum_experiment")
            .password(env::var("STRATUM_PG_TEST_PASSWORD").expect("fixture password"))
            .connect(NoTls)
            .await
            .expect("private socket");
        let io = tokio::spawn(io);
        assert_eq!(
            db.query_one("SHOW listen_addresses", &[])
                .await
                .unwrap()
                .get::<_, String>(0),
            ""
        );
        db.batch_execute(include_str!("../../../deploy/postgres/0001_server.sql"))
            .await
            .unwrap();
        db.batch_execute(
            "INSERT INTO groups VALUES ('z-lab'),('empty'),('A-other');
             INSERT INTO devices VALUES ('z-pc','z-lab',123),('A-pc','z-lab',NULL),('other','A-other',NULL);
             INSERT INTO identities VALUES (decode('01','hex'),'z-pc','agent','z-lab'),
                   (decode('02','hex'),'viewer','viewer','z-lab');
             INSERT INTO revoked_agent_keys VALUES (decode('01','hex'));
             INSERT INTO batches(actor,request_key,group_id,action) VALUES
                   ('op','older','z-lab','{\"type\":\"inventory\"}'),
                   ('op','latest','z-lab','{\"type\":\"inventory\"}'),
                   ('op','failed','z-lab','{\"type\":\"inventory\"}'),
                   ('op','foreign','A-other','{\"type\":\"inventory\"}'),
                   ('op','os','z-lab','{\"type\":\"os_release\"}');
             INSERT INTO tasks(batch_id,device_id,status,detail)
               SELECT id,'z-pc',CASE WHEN request_key='failed' THEN 'failed' ELSE 'applied' END,
                      request_key FROM batches ORDER BY id;"
        ).await.unwrap();
        assert_eq!(active_identity(&db, &[1]).await.unwrap(), None);
        assert_eq!(active_identity(&db, &[3]).await.unwrap(), None);
        assert_eq!(
            active_identity(&db, &[2]).await.unwrap(),
            Some(ScopedIdentity {
                id: "viewer".into(),
                role: "viewer".into(),
                group: "z-lab".into(),
            })
        );
        assert_eq!(
            list_groups(&db).await.unwrap(),
            ["A-other", "empty", "z-lab"]
        );
        assert!(list_devices(&db, "missing").await.unwrap().is_none());
        assert!(list_devices(&db, "empty")
            .await
            .unwrap()
            .unwrap()
            .is_empty());
        assert_eq!(
            serde_json::to_value(list_devices(&db, "z-lab").await.unwrap()).unwrap(),
            serde_json::json!([{"id":"A-pc","last_seen_at":null},{"id":"z-pc","last_seen_at":123}])
        );
        assert!(device_card(&db, "z-pc", "A-other").await.unwrap().is_none());
        let card = device_card(&db, "z-pc", "z-lab").await.unwrap().unwrap();
        assert_eq!(card.last_seen_at, Some(123));
        assert_eq!(card.last_known_os.as_deref(), Some("os"));
        assert_eq!(card.inventory_detail.as_deref(), Some("latest"));
        db.execute("UPDATE tasks SET detail=NULL WHERE detail='latest'", &[])
            .await
            .unwrap();
        assert!(device_card(&db, "z-pc", "z-lab")
            .await
            .unwrap()
            .unwrap()
            .inventory_detail
            .is_none());
        // Receipts may arrive out of creation order. A failed inventory or
        // another group's task must not replace the last successful observation.
        assert!(policy_observations(&db, "missing").await.unwrap().is_none());
        assert!(policy_observations(&db, "empty")
            .await
            .unwrap()
            .unwrap()
            .is_empty());
        db.batch_execute(
            "INSERT INTO events(group_id,actor,event,object,attempt,at)
             SELECT b.group_id,'agent/z-pc','task.applied',t.id::text,t.attempt,210
             FROM tasks t JOIN batches b ON b.id=t.batch_id WHERE b.request_key='latest';
             INSERT INTO events(group_id,actor,event,object,attempt,at)
             SELECT b.group_id,'agent/z-pc','task.applied',t.id::text,t.attempt,211
             FROM tasks t JOIN batches b ON b.id=t.batch_id WHERE b.request_key='older';
             INSERT INTO events(group_id,actor,event,object,attempt,at)
             SELECT b.group_id,'agent/z-pc','task.failed',t.id::text,t.attempt,212
             FROM tasks t JOIN batches b ON b.id=t.batch_id WHERE b.request_key='failed';",
        )
        .await
        .unwrap();
        let observations = policy_observations(&db, "z-lab").await.unwrap().unwrap();
        assert_eq!(observations.len(), 2);
        assert_eq!(observations[0].id, "A-pc");
        assert_eq!(observations[0].received_at, None);
        assert_eq!(observations[1].id, "z-pc");
        assert_eq!(observations[1].received_at, Some(211));
        assert_eq!(observations[1].detail.as_deref(), Some("older"));
        // Same group/exact module and receipt-order projection, without new schema.
        db.batch_execute(
            "INSERT INTO batches(actor,request_key,group_id,action) VALUES
                ('op','obs-install','z-lab','{\"type\":\"module_install\",\"release\":{\"release\":{\"id\":\"probe\"}}}'),
                ('op','obs-status','z-lab','{\"type\":\"module_status\",\"id\":\"probe\"}'),
                ('op','obs-failed','z-lab','{\"type\":\"module_remove\",\"id\":\"probe\"}'),
                ('op','obs-other','z-lab','{\"type\":\"module_status\",\"id\":\"other\"}'),
                ('op','obs-foreign','A-other','{\"type\":\"module_status\",\"id\":\"probe\"}');
             INSERT INTO tasks(batch_id,device_id,status,attempt,detail)
               SELECT id,'z-pc',CASE WHEN request_key='obs-failed' THEN 'failed' ELSE 'applied' END,1,request_key
               FROM batches WHERE request_key LIKE 'obs-%' ORDER BY id;
             INSERT INTO events(group_id,actor,event,object,attempt,at)
               SELECT b.group_id,'agent/z-pc','task.applied',t.id::text,1,310
               FROM tasks t JOIN batches b ON b.id=t.batch_id WHERE b.request_key='obs-status';
             INSERT INTO events(group_id,actor,event,object,attempt,at)
               SELECT b.group_id,'agent/z-pc','task.applied',t.id::text,1,311
               FROM tasks t JOIN batches b ON b.id=t.batch_id WHERE b.request_key='obs-install';
             INSERT INTO events(group_id,actor,event,object,attempt,at)
               SELECT b.group_id,'agent/z-pc','task.applied',t.id::text,1,312
               FROM tasks t JOIN batches b ON b.id=t.batch_id WHERE b.request_key IN ('obs-other','obs-foreign');",
        ).await.unwrap();
        assert!(module_observations(&db, "missing", "probe", None)
            .await
            .unwrap()
            .is_none());
        assert!(module_observations(&db, "empty", "probe", None)
            .await
            .unwrap()
            .unwrap()
            .is_empty());
        let modules = module_observations(&db, "z-lab", "probe", None)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(modules.len(), 2);
        assert_eq!(modules[0].id, "A-pc");
        assert_eq!(modules[0].observed_task_id, None);
        assert_eq!(modules[1].id, "z-pc");
        assert_eq!(modules[1].received_at, Some(311));
        assert_eq!(modules[1].detail.as_deref(), Some("obs-install"));
        assert_eq!(modules[1].latest_task_status.as_deref(), Some("failed"));
        assert_ne!(modules[1].observed_task_id, modules[1].latest_task_id);
        db.batch_execute("DELETE FROM events WHERE at IN (310,311,312);
            DELETE FROM tasks WHERE batch_id IN (SELECT id FROM batches WHERE request_key LIKE 'obs-%');
            DELETE FROM batches WHERE request_key LIKE 'obs-%';").await.unwrap();
        // Keep original fixture event counts for the following tests.
        db.execute("DELETE FROM events WHERE at IN (210,211,212)", &[])
            .await
            .unwrap();
        tasks::tests::verify(&mut db).await;
        dispatch::tests::verify(&mut db).await;
        credentials::tests::verify(&mut db).await;
        admin::tests::verify(&mut db).await;
        catalog::tests::verify(&mut db).await;
        // Upgrade only after every v1 test finishes.
        rollout::tests::verify(&mut db).await;
        tasks::tests::verify_catalog_fence(&mut db).await;
        tasks::tests::verify_service_capability_fence(&mut db).await;
        drop(db);
        io.await.unwrap().unwrap();
        println!("PASS: production PostgreSQL v1 read + task storage on the private PostgreSQL 18 socket");
    }
}
