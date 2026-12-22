//! Group and device registry operations.
use super::{
    enrollment, event, fingerprint, registration_error, storage, valid_id, valid_token, Actor,
    ApiError, App,
};
use crate::contract::Role;
use axum::{
    extract::{Path, Query, State},
    http::StatusCode,
    Json,
};
use rusqlite::{params, Connection, TransactionBehavior};
use serde::Deserialize;
use serde_json::{json, Value};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct GroupInput {
    pub(super) id: String,
}

pub(super) async fn create_group(
    actor: Actor,
    State(app): State<App>,
    Json(input): Json<GroupInput>,
) -> Result<StatusCode, ApiError> {
    actor.admin()?;
    if !valid_id(&input.id) {
        return Err(ApiError::bad("invalid group identifier"));
    }
    #[cfg(feature = "postgres-storage")]
    if let Some(mut db) = app.pg().await? {
        storage::postgres::create_group(&mut db, input).await?;
        return Ok(StatusCode::CREATED);
    }
    let mut db = app.db()?;
    let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
    tx.execute("INSERT INTO groups (id) VALUES (?1)", [&input.id])
        .map_err(registration_error)?;
    event(&tx, &input.id, &actor, "group.created", &input.id, None)?;
    tx.commit()?;
    Ok(StatusCode::CREATED)
}

pub(super) async fn groups(
    actor: Actor,
    State(app): State<App>,
) -> Result<Json<Vec<String>>, ApiError> {
    let ids = match actor {
        Actor::Admin => {
            #[cfg(feature = "postgres-storage")]
            if let Some(db) = app.pg().await? {
                return Ok(Json(storage::postgres::list_groups(&db).await?));
            }
            let db = app.db()?;
            storage::list_groups(&db)?
        }
        Actor::Scoped { group, role, .. } if role != "agent" => vec![group],
        _ => return Err(ApiError::forbidden()),
    };
    Ok(Json(ids))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct DeviceInput {
    pub(super) id: String,
    pub(super) group: String,
    pub(super) token: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct OperatorInput {
    pub(super) id: String,
    pub(super) group: String,
    pub(super) token: String,
    pub(super) role: Role,
}

pub(super) async fn register_device(
    actor: Actor,
    State(app): State<App>,
    Json(input): Json<DeviceInput>,
) -> Result<StatusCode, ApiError> {
    actor.admin()?;
    #[cfg(feature = "postgres-storage")]
    if let Some(mut db) = app.pg().await? {
        storage::postgres::register_device(&mut db, input, |token| app.is_admin(token)).await?;
        return Ok(StatusCode::CREATED);
    }
    register(app, actor, input.id, input.group, input.token, "agent")
}

pub(super) async fn register_operator(
    actor: Actor,
    State(app): State<App>,
    Json(input): Json<OperatorInput>,
) -> Result<StatusCode, ApiError> {
    actor.admin()?;
    #[cfg(feature = "postgres-storage")]
    if let Some(mut db) = app.pg().await? {
        storage::postgres::register_operator(&mut db, input, |token| app.is_admin(token)).await?;
        return Ok(StatusCode::CREATED);
    }
    register(
        app,
        actor,
        input.id,
        input.group,
        input.token,
        input.role.as_str(),
    )
}

fn register(
    app: App,
    actor: Actor,
    id: String,
    group: String,
    token: String,
    role: &str,
) -> Result<StatusCode, ApiError> {
    actor.admin()?;
    if !valid_id(&id) || !valid_id(&group) || !valid_token(&token) {
        return Err(ApiError::bad("invalid identifier or credential format"));
    }
    if app.is_admin(&token) {
        return Err(ApiError::conflict("credential is already assigned"));
    }
    let mut db = app.db()?;
    let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
    require_group(&tx, &group)?;
    let credential = fingerprint(&token);
    enrollment::require_unreserved_key(&tx, &credential)?;
    let kind = if role == "agent" {
        tx.execute(
            "INSERT INTO devices (id, group_id) VALUES (?1, ?2)",
            params![id, group],
        )
        .map_err(registration_error)?;
        "device.registered"
    } else {
        "operator.registered"
    };
    tx.execute(
        "INSERT INTO identities (digest, id, role, group_id) VALUES (?1, ?2, ?3, ?4)",
        params![credential.as_ref(), id, role, group],
    )
    .map_err(registration_error)?;
    event(&tx, &group, &actor, kind, &id, None)?;
    tx.commit()?;
    Ok(StatusCode::CREATED)
}

pub(super) fn require_group(db: &Connection, group: &str) -> Result<(), ApiError> {
    storage::group_exists(db, group)?
        .then_some(())
        .ok_or_else(ApiError::missing)
}

#[derive(Deserialize)]
pub(super) struct GroupQuery {
    pub(super) group: String,
    #[serde(default)]
    pub(super) after: i64,
}

pub(super) async fn devices(
    actor: Actor,
    State(app): State<App>,
    Query(scope): Query<GroupQuery>,
) -> Result<Json<Vec<storage::DeviceSummary>>, ApiError> {
    actor.operator_group(&scope.group, false)?;
    #[cfg(feature = "postgres-storage")]
    if let Some(db) = app.pg().await? {
        return storage::postgres::list_devices(&db, &scope.group)
            .await?
            .map(Json)
            .ok_or_else(ApiError::missing);
    }
    let db = app.db()?;
    storage::list_devices(&db, &scope.group)?
        .map(Json)
        .ok_or_else(ApiError::missing)
}

pub(super) async fn device(
    actor: Actor,
    State(app): State<App>,
    Path(id): Path<String>,
    Query(scope): Query<GroupQuery>,
) -> Result<Json<Value>, ApiError> {
    actor.operator_group(&scope.group, false)?;
    if !valid_id(&id) {
        return Err(ApiError::bad("invalid device identifier"));
    }
    let card = app
        .read_card(&id, &scope.group)
        .await?
        .ok_or_else(ApiError::missing)?;
    let last_inventory = card
        .inventory_detail
        .and_then(|detail| serde_json::from_str::<Value>(&detail).ok());
    Ok(Json(json!({
        "id": id,
        "group": scope.group,
        "last_seen_at": card.last_seen_at,
        "last_known_os": card.last_known_os,
        "last_inventory": last_inventory,
    })))
}
