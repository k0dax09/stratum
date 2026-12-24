//! Scoped, read-only operational fence index; never settles or releases records.
use super::{service_operations, storage, valid_id, Actor, ApiError, App};
use axum::{
    extract::{Query, State},
    Json,
};
use serde::{Deserialize, Serialize};

const PAGE: usize = 50;

#[derive(Clone, Copy, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum Source {
    Service,
    Rollout,
}
impl Source {
    pub(super) fn supported(self, version: i64) -> bool {
        match self {
            Self::Service => version == 7,
            Self::Rollout => (3..=7).contains(&version),
        }
    }
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Scope {
    pub(super) group: String,
    pub(super) source: Source,
    pub(super) device: Option<String>,
    pub(super) after: Option<String>,
}
impl Scope {
    fn validate(&self) -> Result<(), ApiError> {
        if !valid_id(&self.group) || self.device.as_deref().is_some_and(|id| !valid_id(id)) {
            return Err(ApiError::bad("invalid reconciliation group or device"));
        }
        if let Some(after) = &self.after {
            let valid = match self.source {
                Source::Service => storage::service_operations::id_valid(after),
                Source::Rollout => after
                    .parse::<i64>()
                    .is_ok_and(|v| v > 0 && v.to_string() == *after),
            };
            if !valid {
                return Err(ApiError::bad("invalid reconciliation cursor"));
            }
        }
        Ok(())
    }
    pub(super) fn task_after(&self) -> i64 {
        self.after
            .as_deref()
            .and_then(|v| v.parse().ok())
            .unwrap_or(0)
    }
}

#[derive(Serialize)]
#[serde(tag = "source", rename_all = "snake_case")]
pub(super) enum Item {
    Service {
        id: String,
        group: String,
        device: String,
        epoch: String,
        unit: String,
        verb: storage::service_operations::Verb,
        issued_at: i64,
        deadline: i64,
        terminal_at: Option<i64>,
        state: &'static str,
        reason: &'static str,
    },
    Rollout {
        id: String,
        group: String,
        device: String,
        rollout_id: String,
        stage: String,
        attempt: i64,
        lease_until: Option<i64>,
        state: &'static str,
        reason: &'static str,
    },
}
impl Item {
    fn id(&self) -> &str {
        match self {
            Self::Service { id, .. } | Self::Rollout { id, .. } => id,
        }
    }
}
#[derive(Serialize)]
pub(super) struct Page {
    group: String,
    source: Source,
    schema_version: i64,
    supported: bool,
    observed_at: i64,
    items: Vec<Item>,
    next_after: Option<String>,
}
pub(super) fn page(scope: &Scope, version: i64, now: i64, mut items: Vec<Item>) -> Page {
    let more = items.len() > PAGE;
    items.truncate(PAGE);
    let next_after = if more {
        items.last().map(|i| i.id().to_owned())
    } else {
        None
    };
    Page {
        group: scope.group.clone(),
        source: scope.source,
        schema_version: version,
        supported: scope.source.supported(version),
        observed_at: now,
        items,
        next_after,
    }
}

pub(super) async fn list(
    actor: Actor,
    State(app): State<App>,
    Query(scope): Query<Scope>,
) -> Result<Json<Page>, ApiError> {
    actor.operator_group(&scope.group, false)?;
    scope.validate()?;
    let epoch = service_operations::observed_epoch(&app).await;
    #[cfg(feature = "postgres-storage")]
    if let Some(mut db) = app.pg().await? {
        return Ok(Json(
            storage::reconciliation::postgres(&mut db, &scope, epoch.as_deref()).await?,
        ));
    }
    let mut db = app.db()?;
    Ok(Json(storage::reconciliation::sqlite(
        &mut db,
        &scope,
        epoch.as_deref(),
    )?))
}
