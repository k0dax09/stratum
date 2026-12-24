//! Immutable rollout registry and shared exact plan validation.
mod recovery_view;
mod stages;

pub(super) use recovery_view::{recovery, recovery_view_sqlite, RecoveryTask, RecoveryView};
#[cfg(feature = "postgres-storage")]
pub(super) use recovery_view::{recovery_rows, RecoveryRow};
#[cfg(feature = "postgres-storage")]
pub(super) use stages::{
    batch_check, dispatch_for, predecessors, select_stage, stage_key, BatchCheck, BatchRow,
    ProbeReceipt, StageSubmit, FRESH_UNAVAILABLE, OFFLINE, PRIOR_UNCONFIRMED, PROBE_TTL,
    PROBE_UNCONFIRMED, STAGE_UNAVAILABLE, STOPPED,
};
pub(super) use stages::{get_stage, submit_stage};

use crate::contract::{Action, PackageGroupUpdatePin, SnapshotTarget};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Stage {
    pub(super) group: String,
    pub(super) targets: Vec<SnapshotTarget>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct RolloutPlan {
    pub(super) name: String,
    pub(super) from_version: String,
    pub(super) version: String,
    pub(super) test: Stage,
    pub(super) pilot: Stage,
    pub(super) production: Stage,
}

impl RolloutPlan {
    pub(super) fn canonical(mut self) -> Result<Self, &'static str> {
        let mut groups = HashSet::new();
        let mut devices = HashSet::new();
        let mut receipts = HashSet::new();
        for stage in [&mut self.test, &mut self.pilot, &mut self.production] {
            if !crate::api::valid_id(&stage.group) || !groups.insert(stage.group.clone()) {
                return Err("invalid or repeated rollout group");
            }
            // Reuse the exact wire validation rather than introducing a second package grammar.
            let action = Action::PackageUpdateGroupExact {
                update: PackageGroupUpdatePin {
                    name: self.name.clone(),
                    from_version: self.from_version.clone(),
                    version: self.version.clone(),
                    targets: stage.targets.clone(),
                },
            };
            if !action.validate() {
                return Err("invalid exact update or snapshot targets");
            }
            for target in &stage.targets {
                if !devices.insert(target.device_id.clone())
                    || !receipts.insert(target.snapshot_id.to_ascii_lowercase())
                {
                    return Err("repeated rollout device or snapshot");
                }
            }
            stage
                .targets
                .sort_unstable_by(|a, b| a.device_id.cmp(&b.device_id));
        }
        Ok(self)
    }
}

use super::{catalog, event, require_group, Actor, ApiError, App};
use axum::{
    extract::{Path, State},
    http::StatusCode,
    Json,
};
use rusqlite::{params, Connection, OptionalExtension, TransactionBehavior};

impl RolloutPlan {
    pub(super) fn stages(&self) -> [&Stage; 3] {
        [&self.test, &self.pilot, &self.production]
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct CreateInput {
    id: String,
    plan: RolloutPlan,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct StopInput {
    reason: String,
}

#[derive(Serialize)]
pub(super) struct RolloutView {
    pub(super) id: String,
    pub(super) plan: RolloutPlan,
    pub(super) phase: String,
    pub(super) reason: Option<String>,
    pub(super) created_at: i64,
    pub(super) stopped_at: Option<i64>,
}

#[derive(Deserialize, Serialize, Debug, PartialEq, Eq)]
pub(super) struct RolloutCursor {
    pub(super) before_at: i64,
    pub(super) before_id: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct RolloutListQuery {
    before_at: Option<i64>,
    before_id: Option<String>,
}
impl RolloutListQuery {
    fn cursor(self) -> Result<Option<RolloutCursor>, ApiError> {
        match (self.before_at, self.before_id) {
            (None, None) => Ok(None),
            (Some(before_at), Some(before_id))
                if before_at >= 0 && crate::api::valid_id(&before_id) =>
            {
                Ok(Some(RolloutCursor {
                    before_at,
                    before_id,
                }))
            }
            _ => Err(ApiError::bad("expected both valid rollout cursor fields")),
        }
    }
}
#[derive(Serialize)]
pub(super) struct RolloutSummary {
    pub(super) id: String,
    pub(super) package: String,
    pub(super) from_version: String,
    pub(super) target_version: String,
    pub(super) phase: String,
    pub(super) reason: Option<String>,
    pub(super) created_at: i64,
    pub(super) stopped_at: Option<i64>,
}
#[derive(Serialize)]
pub(super) struct RolloutPage {
    pub(super) items: Vec<RolloutSummary>,
    pub(super) next: Option<RolloutCursor>,
}
pub(super) fn page_from_views(mut views: Vec<RolloutView>) -> RolloutPage {
    let more = views.len() > 50;
    views.truncate(50);
    let next = more.then(|| {
        let last = views.last().expect("nonempty next page");
        RolloutCursor {
            before_at: last.created_at,
            before_id: last.id.clone(),
        }
    });
    let items = views
        .into_iter()
        .map(|view| RolloutSummary {
            id: view.id,
            package: view.plan.name,
            from_version: view.plan.from_version,
            target_version: view.plan.version,
            phase: view.phase,
            reason: view.reason,
            created_at: view.created_at,
            stopped_at: view.stopped_at,
        })
        .collect();
    RolloutPage { items, next }
}
pub(super) async fn list(
    actor: Actor,
    State(app): State<App>,
    axum::extract::Query(query): axum::extract::Query<RolloutListQuery>,
) -> Result<Json<RolloutPage>, ApiError> {
    actor.admin()?;
    let cursor = query.cursor()?;
    #[cfg(feature = "postgres-storage")]
    if let Some(db) = app.pg().await? {
        return Ok(Json(
            super::storage::postgres::list_rollouts(&db, cursor.as_ref()).await?,
        ));
    }
    let db = app.db()?;
    require_v2(&db)?;
    let before_at = cursor.as_ref().map(|c| c.before_at);
    let before_id = cursor.as_ref().map(|c| c.before_id.as_str());
    let mut stmt=db.prepare("SELECT id,plan,phase,reason,created_at,stopped_at FROM rollout_plans WHERE (?1 IS NULL OR created_at<?1 OR (created_at=?1 AND id COLLATE BINARY>?2)) ORDER BY created_at DESC,id COLLATE BINARY LIMIT 51")?;
    let views = stmt
        .query_map(params![before_at, before_id], |row| {
            Ok((
                row.get(0)?,
                row.get(1)?,
                row.get(2)?,
                row.get(3)?,
                row.get(4)?,
                row.get(5)?,
            ))
        })?
        .map(|row| {
            let (id, plan, phase, reason, created, stopped) = row?;
            RolloutView::decode(id, plan, phase, reason, created, stopped)
        })
        .collect::<Result<Vec<_>, ApiError>>()?;
    Ok(Json(page_from_views(views)))
}

pub(super) const UNAVAILABLE: ApiError = ApiError(
    StatusCode::SERVICE_UNAVAILABLE,
    "rollout registry requires explicit schema v2 upgrade",
);
pub(super) const DIFFERENT: &str = "rollout ID already has a different immutable plan";
pub(super) const ROSTER: &str = "group differs from frozen rollout devices";
pub(super) const CATALOG: &str = "group package list differs from rollout package";

impl RolloutView {
    pub(super) fn decode(
        id: String,
        data: String,
        phase: String,
        reason: Option<String>,
        created_at: i64,
        stopped_at: Option<i64>,
    ) -> Result<Self, ApiError> {
        let plan: RolloutPlan = serde_json::from_str(&data).map_err(ApiError::internal)?;
        let plan = plan.canonical().map_err(ApiError::internal)?;
        if !matches!(
            (phase.as_str(), reason.as_ref(), stopped_at),
            ("open", None, None) | ("stopped", Some(_), Some(_))
        ) {
            return Err(ApiError::internal("invalid rollout state"));
        }
        Ok(Self {
            id,
            plan,
            phase,
            reason,
            created_at,
            stopped_at,
        })
    }
}

fn require_v2(db: &Connection) -> Result<(), ApiError> {
    let version: i64 = db.query_row("PRAGMA user_version", [], |row| row.get(0))?;
    if !matches!(version, 2..=7) {
        return Err(UNAVAILABLE);
    }
    Ok(())
}

fn load(db: &Connection, id: &str) -> Result<Option<RolloutView>, ApiError> {
    let row = db
        .query_row(
            "SELECT plan,phase,reason,created_at,stopped_at FROM rollout_plans WHERE id=?1",
            [id],
            |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, Option<String>>(2)?,
                    row.get::<_, i64>(3)?,
                    row.get::<_, Option<i64>>(4)?,
                ))
            },
        )
        .optional()?;
    row.map(|(plan, phase, reason, created_at, stopped_at)| {
        RolloutView::decode(id.into(), plan, phase, reason, created_at, stopped_at)
    })
    .transpose()
}

pub(super) async fn create(
    actor: Actor,
    State(app): State<App>,
    Json(input): Json<CreateInput>,
) -> Result<(StatusCode, Json<RolloutView>), ApiError> {
    actor.admin()?;
    if !crate::api::valid_id(&input.id) {
        return Err(ApiError::bad("invalid rollout ID"));
    }
    let plan = input.plan.canonical().map_err(ApiError::bad)?;
    #[cfg(feature = "postgres-storage")]
    if let Some(mut db) = app.pg().await? {
        let (created, view) =
            super::storage::postgres::create_rollout(&mut db, &input.id, &plan).await?;
        return Ok((
            if created {
                StatusCode::CREATED
            } else {
                StatusCode::OK
            },
            Json(view),
        ));
    }
    let mut db = app.db()?;
    let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
    require_v2(&tx)?;
    if let Some(view) = load(&tx, &input.id)? {
        if view.plan != plan {
            return Err(ApiError::conflict(DIFFERENT));
        }
        return Ok((StatusCode::OK, Json(view)));
    }
    for stage in plan.stages() {
        require_group(&tx, &stage.group)?;
        let mut query = tx.prepare("SELECT id FROM devices WHERE group_id=?1 ORDER BY id")?;
        let devices = query
            .query_map([&stage.group], |row| row.get::<_, String>(0))?
            .collect::<Result<Vec<_>, _>>()?;
        if devices
            .iter()
            .map(String::as_str)
            .ne(stage.targets.iter().map(|t| t.device_id.as_str()))
        {
            return Err(ApiError::conflict(ROSTER));
        }
        if catalog::read(&tx, &stage.group)? != [plan.name.clone()] {
            return Err(ApiError::conflict(CATALOG));
        }
    }
    let payload = serde_json::to_string(&plan).map_err(ApiError::internal)?;
    tx.execute(
        "INSERT INTO rollout_plans(id,plan) VALUES (?1,?2)",
        params![input.id, payload],
    )?;
    for stage in plan.stages() {
        event(
            &tx,
            &stage.group,
            &actor,
            "rollout.created",
            &input.id,
            None,
        )?;
    }
    let view = load(&tx, &input.id)?.ok_or_else(ApiError::missing)?;
    tx.commit()?;
    Ok((StatusCode::CREATED, Json(view)))
}

pub(super) async fn get(
    actor: Actor,
    State(app): State<App>,
    Path(id): Path<String>,
) -> Result<Json<RolloutView>, ApiError> {
    actor.admin()?;
    if !crate::api::valid_id(&id) {
        return Err(ApiError::bad("invalid rollout ID"));
    }
    #[cfg(feature = "postgres-storage")]
    if let Some(db) = app.pg().await? {
        return Ok(Json(super::storage::postgres::get_rollout(&db, &id).await?));
    }
    let db = app.db()?;
    require_v2(&db)?;
    Ok(Json(load(&db, &id)?.ok_or_else(ApiError::missing)?))
}

pub(super) async fn stop(
    actor: Actor,
    State(app): State<App>,
    Path(id): Path<String>,
    Json(input): Json<StopInput>,
) -> Result<Json<RolloutView>, ApiError> {
    actor.admin()?;
    let reason = input.reason.trim();
    if !crate::api::valid_id(&id)
        || reason.is_empty()
        || reason.len() > 256
        || reason.chars().any(char::is_control)
    {
        return Err(ApiError::bad("invalid rollout ID or stop reason"));
    }
    #[cfg(feature = "postgres-storage")]
    if let Some(mut db) = app.pg().await? {
        return Ok(Json(
            super::storage::postgres::stop_rollout(&mut db, &id, reason).await?,
        ));
    }
    let mut db = app.db()?;
    let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
    require_v2(&tx)?;
    let view = load(&tx, &id)?.ok_or_else(ApiError::missing)?;
    if view.phase == "stopped" {
        return Ok(Json(view));
    }
    tx.execute(
        "UPDATE rollout_plans SET phase='stopped',reason=?1,stopped_at=unixepoch() WHERE id=?2",
        params![reason, id],
    )?;
    if sqlite_version(&tx)? >= 3 {
        tx.execute(
            "UPDATE tasks SET status='failed',detail=?1
            WHERE batch_id IN(SELECT batch_id FROM rollout_stages WHERE rollout_id=?2)
              AND status='queued' AND attempt=0 AND lease_until IS NULL",
            params![super::storage::CANCELLED_DETAIL, id],
        )?;
    }
    if sqlite_version(&tx)? >= 4 {
        tx.execute("UPDATE tasks SET status='failed',detail='rollout read-only probe stopped',lease_until=NULL
            WHERE batch_id IN(SELECT batch_id FROM rollout_probes WHERE rollout_id=?1) AND status IN('queued','leased')",[&id])?;
    }
    for stage in view.plan.stages() {
        event(&tx, &stage.group, &actor, "rollout.stopped", &id, None)?;
    }
    let view = load(&tx, &id)?.ok_or_else(ApiError::missing)?;
    tx.commit()?;
    Ok(Json(view))
}

fn sqlite_version(db: &Connection) -> Result<i64, ApiError> {
    Ok(db.query_row("PRAGMA user_version", [], |row| row.get(0))?)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct VersionReport {
    package: String,
    installed: bool,
    version: String,
}
fn confirmed_report(detail: Option<&str>, name: &str, version: &str) -> bool {
    let Some(detail) = detail else {
        return false;
    };
    let Ok(reports) = serde_json::from_str::<Vec<VersionReport>>(detail) else {
        return false;
    };
    matches!(reports.as_slice(),[report] if report.installed && report.package==name && report.version==version)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    fn value() -> serde_json::Value {
        json!({
            "name":"fixture","from_version":"1.0-alt1","version":"2.0-alt1",
            "test":{"group":"test","targets":[
                {"device_id":"t-z","snapshot_id":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"},
                {"device_id":"t-a","snapshot_id":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"}]},
            "pilot":{"group":"pilot","targets":[
                {"device_id":"p-a","snapshot_id":"cccccccccccccccccccccccccccccccc"}]},
            "production":{"group":"prod","targets":[
                {"device_id":"r-a","snapshot_id":"dddddddddddddddddddddddddddddddd"}]}
        })
    }
    fn canonical(v: serde_json::Value) -> Result<RolloutPlan, &'static str> {
        serde_json::from_value::<RolloutPlan>(v)
            .map_err(|_| "invalid shape")?
            .canonical()
    }
    #[test]
    fn package_version_confirmation_rejects_history_mismatch_and_malformed_reports() {
        assert!(confirmed_report(
            Some(r#"[{"package":"fixture","installed":true,"version":"2.0-alt1"}]"#),
            "fixture",
            "2.0-alt1"
        ));
        for detail in [
            None,
            Some(r#"[{"package":"fixture","installed":true,"version":"1.0-alt1"}]"#),
            Some(r#"[{"package":"fixture","installed":false,"version":"2.0-alt1"}]"#),
            Some(
                r#"[{"package":"fixture","installed":true,"version":"2.0-alt1","error":"failed"}]"#,
            ),
            Some(r#"[{"package":"other","installed":true,"version":"2.0-alt1"}]"#),
            Some(
                r#"[{"package":"fixture","installed":true,"version":"2.0-alt1","version":"2.0-alt1"}]"#,
            ),
            Some(
                r#"[{"package":"fixture","installed":true,"version":"2.0-alt1"},{"package":"fixture","installed":true,"version":"2.0-alt1"}]"#,
            ),
            Some(r#"{"package":"fixture","installed":true,"version":"2.0-alt1"}"#),
        ] {
            assert!(
                !confirmed_report(detail, "fixture", "2.0-alt1"),
                "{detail:?}"
            );
        }
    }
    #[test]
    fn immutable_rollout_plan_is_canonical_and_exact() {
        let plan = canonical(value()).unwrap();
        assert_eq!(plan.test.targets[0].device_id, "t-a");
        let mut reordered = value();
        reordered["test"]["targets"]
            .as_array_mut()
            .unwrap()
            .reverse();
        assert_eq!(canonical(reordered).unwrap(), plan);
        for (path, replacement) in [
            ("/pilot/group", json!("test")),
            ("/pilot/targets/0/device_id", json!("t-a")),
            (
                "/pilot/targets/0/snapshot_id",
                json!("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"),
            ),
            ("/pilot/targets/0/snapshot_id", json!("short")),
            ("/pilot/targets", json!([])),
            ("/production/group", json!("bad/group")),
            ("/version", json!("1.0-alt1")),
            ("/version", json!("2.0 alt1")),
            ("/name", json!("fixture;evil")),
        ] {
            let mut bad = value();
            *bad.pointer_mut(path).unwrap() = replacement;
            assert!(canonical(bad).is_err(), "{path}");
        }
        let mut bad = value();
        bad["extra"] = json!(true);
        assert!(canonical(bad).is_err());
        let mut bad = value();
        bad.as_object_mut().unwrap().remove("production");
        assert!(canonical(bad).is_err());
        assert!(
            serde_json::from_str::<RolloutPlan>(&value().to_string().replacen(
                "\"name\":",
                "\"name\":\"other\",\"name\":",
                1
            ))
            .is_err()
        );
    }
}
