//! HTTP routes for historical module observations and update projections.
use super::{storage, valid_id, Actor, ApiError, App};
use crate::module_bundle;
use crate::modules::observation::{
    observations_projection,
    updates::{overview_projection, update_projection, UpdateOverview, UpdateResponse},
    ModuleObservationRow, ModuleObservationsResponse,
};
use axum::{
    extract::{Query, State},
    Json,
};
use serde::Deserialize;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct ObservationQuery {
    group: String,
    id: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct UpdateQuery {
    group: String,
    id: String,
    device: String,
}

pub(super) async fn status(
    actor: Actor,
    State(app): State<App>,
    scope: Result<Query<ObservationQuery>, axum::extract::rejection::QueryRejection>,
) -> Result<Json<ModuleObservationsResponse>, ApiError> {
    let Query(scope) = scope.map_err(|_| ApiError::bad("invalid module observations query"))?;
    actor.operator_group(&scope.group, false)?;
    if !valid_id(&scope.group)
        || !module_bundle::valid_id(&scope.id)
        || matches!(scope.id.as_str(), "os-release" | "os_release")
    {
        return Err(ApiError::bad("invalid group or module identifier"));
    }
    let rows: Option<Vec<ModuleObservationRow>>;
    #[cfg(feature = "postgres-storage")]
    if let Some(db) = app.pg().await? {
        rows = storage::postgres::module_observations(&*db, &scope.group, &scope.id, None).await?;
    } else {
        rows = storage::module_observations(&*app.db()?, &scope.group, &scope.id, None)?;
    }
    #[cfg(not(feature = "postgres-storage"))]
    {
        rows = storage::module_observations(&*app.db()?, &scope.group, &scope.id, None)?;
    }
    let rows = rows.ok_or_else(ApiError::missing)?;
    Ok(Json(observations_projection(scope.group, scope.id, rows)))
}

pub(super) async fn update_candidates(
    actor: Actor,
    State(app): State<App>,
    scope: Result<Query<UpdateQuery>, axum::extract::rejection::QueryRejection>,
) -> Result<Json<UpdateResponse>, ApiError> {
    actor.admin()?;
    let Query(scope) = scope.map_err(|_| ApiError::bad("invalid update candidates query"))?;
    if !valid_id(&scope.group)
        || !valid_id(&scope.device)
        || !module_bundle::valid_id(&scope.id)
        || matches!(scope.id.as_str(), "os-release" | "os_release")
    {
        return Err(ApiError::bad("invalid group, device or module identifier"));
    }
    // One exact device; no group-wide materialization, no state write.
    let (rows, now);
    #[cfg(feature = "postgres-storage")]
    if let Some(db) = app.pg().await? {
        rows = storage::postgres::module_observations(
            &*db,
            &scope.group,
            &scope.id,
            Some(&scope.device),
        )
        .await?;
        now = db
            .query_one(
                "SELECT floor(extract(epoch FROM clock_timestamp()))::bigint",
                &[],
            )
            .await?
            .try_get::<_, i64>(0)?;
    } else {
        let db = app.db()?;
        rows = storage::module_observations(&db, &scope.group, &scope.id, Some(&scope.device))?;
        now = db.query_row("SELECT unixepoch()", [], |r| r.get::<_, i64>(0))?;
    }
    #[cfg(not(feature = "postgres-storage"))]
    {
        let db = app.db()?;
        rows = storage::module_observations(&db, &scope.group, &scope.id, Some(&scope.device))?;
        now = db.query_row("SELECT unixepoch()", [], |r| r.get::<_, i64>(0))?;
    }
    let row = rows
        .and_then(|mut rows| if rows.len() == 1 { rows.pop() } else { None })
        .ok_or_else(ApiError::missing)?;
    let catalog = app.module_catalog()?;
    Ok(Json(update_projection(
        scope.group,
        scope.id,
        scope.device,
        row,
        now,
        &catalog,
    )))
}

pub(super) async fn update_overview(
    actor: Actor,
    State(app): State<App>,
    scope: Result<Query<ObservationQuery>, axum::extract::rejection::QueryRejection>,
) -> Result<Json<UpdateOverview>, ApiError> {
    actor.admin()?;
    let Query(scope) = scope.map_err(|_| ApiError::bad("invalid update overview query"))?;
    if !valid_id(&scope.group)
        || !module_bundle::valid_id(&scope.id)
        || matches!(scope.id.as_str(), "os-release" | "os_release")
    {
        return Err(ApiError::bad("invalid group or module identifier"));
    }
    let snapshot;
    #[cfg(feature = "postgres-storage")]
    if let Some(mut db) = app.pg().await? {
        snapshot = storage::postgres::module_overview(&mut db, &scope.group, &scope.id).await?;
    } else {
        snapshot = storage::module_overview(&mut *app.db()?, &scope.group, &scope.id)?;
    }
    #[cfg(not(feature = "postgres-storage"))]
    {
        snapshot = storage::module_overview(&mut *app.db()?, &scope.group, &scope.id)?;
    }
    let (rows, now) = snapshot.ok_or_else(ApiError::missing)?;
    let catalog = app.module_catalog()?;
    Ok(Json(overview_projection(
        scope.group,
        scope.id,
        rows,
        now,
        &catalog,
    )))
}
