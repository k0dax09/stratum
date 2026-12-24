//! Shared managed-artifact lease checks and optional memory budget.
//! Legacy mode is unchanged; bounded mode requires negotiated retry support.
use super::{headers::single_header, ApiError, App};
use crate::contract::Action;
use axum::{
    body::Bytes,
    http::{HeaderMap, StatusCode},
};
use rusqlite::{params, OptionalExtension};
use std::{error::Error, sync::Arc, time::Duration};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

const MAX_IN_FLIGHT: usize = 32;
const WAIT: Duration = Duration::from_secs(2);

pub(super) struct ArtifactLimiter {
    slots: Arc<Semaphore>,
}

fn parse_limit(raw: Option<&str>) -> Result<Option<usize>, &'static str> {
    let Some(raw) = raw else {
        return Ok(None);
    };
    if raw == "0" {
        return Ok(None);
    }
    if raw.is_empty() || !raw.bytes().all(|b| b.is_ascii_digit()) {
        return Err("STRATUM_CORE_ARTIFACT_MAX_IN_FLIGHT must be 0 or 1–32");
    }
    raw.parse::<usize>()
        .ok()
        .filter(|limit| (1..=MAX_IN_FLIGHT).contains(limit))
        .map(Some)
        .ok_or("STRATUM_CORE_ARTIFACT_MAX_IN_FLIGHT must be 0 or 1–32")
}

impl ArtifactLimiter {
    pub(super) fn new(limit: usize) -> Self {
        Self {
            slots: Arc::new(Semaphore::new(limit)),
        }
    }

    pub(super) async fn configured(app: &App, tls: bool) -> Result<Option<Self>, Box<dyn Error>> {
        let raw = match std::env::var("STRATUM_CORE_ARTIFACT_MAX_IN_FLIGHT") {
            Ok(raw) => Some(raw),
            Err(std::env::VarError::NotPresent) => None,
            Err(error) => return Err(error.into()),
        };
        let Some(limit) = parse_limit(raw.as_deref())? else {
            return Ok(None);
        };
        if !tls || (app.0.modules.is_none() && app.0.scripts.is_none()) {
            return Err(
                "bounded artifact transfer requires a configured HTTPS module or script catalog"
                    .into(),
            );
        }
        // Do not strand leases issued before this policy was negotiated.
        // A lease with the exact transactional capability receipt survives
        // a restart under the same policy.
        if has_unnegotiated_live_artifact_lease(app).await? {
            return Err(
                "finish unnegotiated live artifact leases before enabling bounded artifact transfers".into(),
            );
        }
        Ok(Some(Self::new(limit)))
    }

    async fn acquire_for(
        &self,
        headers: &HeaderMap,
        wait: Duration,
    ) -> Result<OwnedSemaphorePermit, ApiError> {
        if single_header(headers, crate::contract::ARTIFACT_RETRY_HEADER)
            .map_err(|_| ApiError::forbidden())?
            .is_none_or(|value| value != "1")
        {
            return Err(ApiError::forbidden());
        }
        self.acquire(wait, "artifact transfers busy; retry after lease")
            .await
    }

    async fn acquire(
        &self,
        wait: Duration,
        busy: &'static str,
    ) -> Result<OwnedSemaphorePermit, ApiError> {
        tokio::time::timeout(wait, Arc::clone(&self.slots).acquire_owned())
            .await
            .map_err(|_| ApiError(StatusCode::SERVICE_UNAVAILABLE, busy))?
            .map_err(ApiError::internal)
    }
}

async fn has_unnegotiated_live_artifact_lease(app: &App) -> Result<bool, Box<dyn Error>> {
    #[cfg(feature = "postgres-storage")]
    if let Some(db) = app
        .pg()
        .await
        .map_err(|_| "cannot inspect active artifact leases")?
    {
        return Ok(db.query_one(
            "SELECT EXISTS(SELECT 1 FROM tasks t JOIN batches b ON b.id=t.batch_id
             WHERE t.status='leased' AND t.lease_until>floor(extract(epoch FROM clock_timestamp()))::bigint
             AND b.action::jsonb->>'type' IN ('module_install','module_replace','script_run')
             AND NOT EXISTS(SELECT 1 FROM events e WHERE e.group_id=b.group_id
               AND e.actor='agent/' || t.device_id AND e.event=$1 AND e.object=t.id::text
               AND e.attempt=t.attempt))",
            &[&super::storage::ARTIFACT_RETRY_LEASE_EVENT],
        ).await?.try_get(0)?);
    }
    let db = app
        .db()
        .map_err(|_| "cannot inspect active artifact leases")?;
    Ok(db.query_row(
        "SELECT EXISTS(SELECT 1 FROM tasks t JOIN batches b ON b.id=t.batch_id
         WHERE t.status='leased' AND t.lease_until>unixepoch()
         AND json_extract(b.action,'$.type') IN ('module_install','module_replace','script_run')
         AND NOT EXISTS(SELECT 1 FROM events e WHERE e.group_id=b.group_id
           AND e.actor='agent/' || t.device_id AND e.event=?1 AND e.object=CAST(t.id AS TEXT)
           AND e.attempt=t.attempt))",
        [super::storage::ARTIFACT_RETRY_LEASE_EVENT],
        |row| row.get(0),
    )?)
}

/// Reserve only after role and exact live lease have already been checked.
pub(super) async fn reserve(
    app: &App,
    headers: &HeaderMap,
) -> Result<Option<OwnedSemaphorePermit>, ApiError> {
    match &app.0.artifact_limiter {
        Some(limiter) => limiter.acquire_for(headers, WAIT).await.map(Some),
        None => Ok(None),
    }
}

/// Called after administrator role and roster checks, before any queue
/// transaction. Share the transfer budget without requiring an agent header.
pub(super) async fn verify_for_dispatch<F>(app: &App, read: F) -> Result<(), ApiError>
where
    F: FnOnce() -> Result<Vec<u8>, ApiError> + Send + 'static,
{
    let slot = match &app.0.artifact_limiter {
        Some(limiter) => Some(
            limiter
                .acquire(WAIT, "artifact verification busy; retry same request")
                .await?,
        ),
        None => None,
    };
    drop(read_verified(slot, read).await?);
    Ok(())
}

struct BufferedArtifact {
    bytes: Vec<u8>,
    _slot: OwnedSemaphorePermit,
}

impl AsRef<[u8]> for BufferedArtifact {
    fn as_ref(&self) -> &[u8] {
        &self.bytes
    }
}

/// While bounded, move the permit to the blocking worker, then to the
/// actual bytes. Dropping the HTTP handler does not release the slot while
/// disk verification runs; the final Bytes owner releases it when drained.
pub(super) async fn read_verified<F>(
    slot: Option<OwnedSemaphorePermit>,
    read: F,
) -> Result<Bytes, ApiError>
where
    F: FnOnce() -> Result<Vec<u8>, ApiError> + Send + 'static,
{
    match slot {
        Some(slot) => tokio::task::spawn_blocking(move || {
            let bytes = read()?;
            Ok(Bytes::from_owner(BufferedArtifact { bytes, _slot: slot }))
        })
        .await
        .map_err(ApiError::internal)?,
        None => read().map(Bytes::from),
    }
}

pub(super) async fn ensure_assigned_action(
    app: &App,
    device: &str,
    group: &str,
    credential: &[u8],
    task: i64,
    attempt: i64,
    expected: &Action,
) -> Result<(), ApiError> {
    if &read_assigned_action(app, device, group, credential, task, attempt).await? != expected {
        return Err(ApiError::missing());
    }
    Ok(())
}

pub(super) async fn read_assigned_action(
    app: &App,
    device: &str,
    group: &str,
    credential: &[u8],
    task: i64,
    attempt: i64,
) -> Result<Action, ApiError> {
    #[cfg(feature = "postgres-storage")]
    if let Some(db) = app.pg().await? {
        let row=db.query_opt("SELECT b.action FROM tasks t JOIN batches b ON b.id=t.batch_id WHERE t.id=$1 AND t.device_id=$2 AND b.group_id=$3 AND t.status='leased' AND t.attempt=$4 AND t.lease_until>floor(extract(epoch FROM clock_timestamp()))::bigint AND EXISTS(SELECT 1 FROM identities i WHERE i.digest=$5 AND i.role='agent' AND i.id=$2 AND i.group_id=$3 AND NOT EXISTS(SELECT 1 FROM revoked_agent_keys r WHERE r.digest=i.digest))",&[&task,&device,&group,&attempt,&credential]).await.map_err(ApiError::internal)?.ok_or_else(ApiError::missing)?;
        return decode_action(&row.try_get::<_, String>(0).map_err(ApiError::internal)?);
    }
    let db = app.db()?;
    let payload:String=db.query_row("SELECT b.action FROM tasks t JOIN batches b ON b.id=t.batch_id WHERE t.id=?1 AND t.device_id=?2 AND b.group_id=?3 AND t.status='leased' AND t.attempt=?4 AND t.lease_until>unixepoch() AND EXISTS(SELECT 1 FROM identities i WHERE i.digest=?5 AND i.role='agent' AND i.id=?2 AND i.group_id=?3 AND NOT EXISTS(SELECT 1 FROM revoked_agent_keys r WHERE r.digest=i.digest))",params![task,device,group,attempt,credential],|r|r.get(0)).optional()?.ok_or_else(ApiError::missing)?;
    decode_action(&payload)
}
fn decode_action(payload: &str) -> Result<Action, ApiError> {
    serde_json::from_str::<Action>(payload).map_err(ApiError::internal)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn retry_header() -> HeaderMap {
        let mut headers = HeaderMap::new();
        headers.insert(crate::contract::ARTIFACT_RETRY_HEADER, "1".parse().unwrap());
        headers
    }

    #[test]
    fn explicit_limit_is_bounded_and_legacy_default_is_off() {
        assert_eq!(parse_limit(None), Ok(None));
        assert_eq!(parse_limit(Some("0")), Ok(None));
        assert_eq!(parse_limit(Some("1")), Ok(Some(1)));
        assert_eq!(parse_limit(Some("32")), Ok(Some(32)));
        for value in ["", "00", "33", "-1", "+1", " 2", "9999999999999999999999"] {
            assert!(parse_limit(Some(value)).is_err(), "{value}");
        }
    }

    #[tokio::test]
    async fn enabling_limit_refuses_only_unnegotiated_live_artifact_lease() {
        let app = App::open(":memory:", &"a".repeat(64)).unwrap();
        assert!(!has_unnegotiated_live_artifact_lease(&app).await.unwrap());
        app.db()
            .unwrap()
            .execute_batch(
                r#"INSERT INTO groups VALUES ('lab');
             INSERT INTO devices(id,group_id) VALUES ('pc','lab');
             INSERT INTO batches(actor,request_key,group_id,action)
                VALUES ('admin','artifact','lab','{"type":"module_install"}');
             INSERT INTO tasks(batch_id,device_id,status,attempt,lease_until)
                VALUES (1,'pc','leased',1,unixepoch()+120);"#,
            )
            .unwrap();
        assert!(has_unnegotiated_live_artifact_lease(&app).await.unwrap());
        // Receipt only authorizes the exact device, task and attempt.
        app.db().unwrap().execute(
            "INSERT INTO events(group_id,actor,event,object,attempt) VALUES('lab','agent/pc',?1,'1',2)",
            [super::super::storage::ARTIFACT_RETRY_LEASE_EVENT],
        ).unwrap();
        assert!(has_unnegotiated_live_artifact_lease(&app).await.unwrap());
        app.db()
            .unwrap()
            .execute("UPDATE events SET attempt=1 WHERE object='1'", [])
            .unwrap();
        assert!(!has_unnegotiated_live_artifact_lease(&app).await.unwrap());
        app.db()
            .unwrap()
            .execute("UPDATE tasks SET attempt=2", [])
            .unwrap();
        assert!(has_unnegotiated_live_artifact_lease(&app).await.unwrap());
        app.db()
            .unwrap()
            .execute("UPDATE tasks SET lease_until=unixepoch()-1", [])
            .unwrap();
        assert!(!has_unnegotiated_live_artifact_lease(&app).await.unwrap());
        app.db()
            .unwrap()
            .execute("UPDATE tasks SET lease_until=unixepoch()+120", [])
            .unwrap();
        app.db()
            .unwrap()
            .execute("UPDATE batches SET action=?1", [r#"{"type":"inventory"}"#])
            .unwrap();
        assert!(!has_unnegotiated_live_artifact_lease(&app).await.unwrap());
    }

    #[tokio::test]
    async fn repeated_retry_header_does_not_take_transfer_slot() {
        let limiter = ArtifactLimiter::new(1);
        for value in ["0", "1"] {
            let mut repeated = retry_header();
            repeated.append(
                crate::contract::ARTIFACT_RETRY_HEADER,
                value.parse().unwrap(),
            );
            assert_eq!(
                limiter
                    .acquire_for(&repeated, Duration::from_secs(1))
                    .await
                    .unwrap_err()
                    .0,
                StatusCode::FORBIDDEN
            );
            assert_eq!(limiter.slots.available_permits(), 1);
        }
        assert!(limiter
            .acquire_for(&retry_header(), Duration::ZERO)
            .await
            .is_ok());
    }

    #[tokio::test]
    async fn verified_bytes_hold_slot_until_last_clone_drops() {
        let limiter = ArtifactLimiter::new(1);
        let headers = retry_header();
        assert_eq!(
            limiter
                .acquire_for(&HeaderMap::new(), Duration::ZERO)
                .await
                .unwrap_err()
                .0,
            StatusCode::FORBIDDEN
        );
        let permit = limiter
            .acquire_for(&headers, Duration::from_secs(1))
            .await
            .unwrap();
        let bytes = read_verified(Some(permit), || Ok(vec![1, 2, 3]))
            .await
            .unwrap();
        let clone = bytes.clone();
        drop(bytes);
        assert_eq!(clone.as_ref(), &[1, 2, 3]);
        assert_eq!(
            limiter
                .acquire_for(&headers, Duration::from_millis(5))
                .await
                .unwrap_err()
                .0,
            StatusCode::SERVICE_UNAVAILABLE
        );
        drop(clone);
        assert!(limiter
            .acquire_for(&headers, Duration::from_secs(1))
            .await
            .is_ok());
    }

    #[tokio::test]
    async fn cancelled_handler_does_not_release_running_worker_slot() {
        let limiter = ArtifactLimiter::new(1);
        let headers = retry_header();
        let permit = limiter
            .acquire_for(&headers, Duration::from_secs(1))
            .await
            .unwrap();
        let (started, started_rx) = tokio::sync::oneshot::channel();
        let (release, release_rx) = std::sync::mpsc::channel();
        let work = tokio::spawn(read_verified(Some(permit), move || {
            let _ = started.send(());
            release_rx.recv_timeout(Duration::from_secs(2)).unwrap();
            Ok(vec![1])
        }));
        tokio::time::timeout(Duration::from_secs(1), started_rx)
            .await
            .unwrap()
            .unwrap();
        work.abort();
        assert!(work.await.unwrap_err().is_cancelled());
        assert_eq!(
            limiter
                .acquire_for(&headers, Duration::from_millis(5))
                .await
                .unwrap_err()
                .0,
            StatusCode::SERVICE_UNAVAILABLE
        );
        release.send(()).unwrap();
        assert!(limiter
            .acquire_for(&headers, Duration::from_secs(1))
            .await
            .is_ok());
    }
}
