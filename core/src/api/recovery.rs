//! Administrator-controlled provider key enrollment; no fence mutation.
use super::*;
use serde::Serialize;

pub(super) const UNAVAILABLE: ApiError = ApiError(
    StatusCode::SERVICE_UNAVAILABLE,
    "explicit recovery schema v5 required",
);
pub(super) const INACTIVE: ApiError =
    ApiError(StatusCode::CONFLICT, "device has no active enrolled agent");
pub(super) const PINNED: ApiError = ApiError(StatusCode::CONFLICT, "provider key already pinned");
pub(super) const REUSED: ApiError = ApiError(
    StatusCode::CONFLICT,
    "provider key belongs to another device",
);

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct KeyInput {
    public_key: String,
}
#[derive(Debug, PartialEq, Eq, Serialize)]
pub(super) struct KeyView {
    pub(super) device: String,
    pub(super) public_key: String,
    pub(super) registered_at: i64,
}

fn valid_key(raw: &str) -> bool {
    raw.len() == 64
        && raw
            .bytes()
            .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
        && raw.bytes().any(|b| b != b'0')
}
pub(super) async fn register_key(
    actor: Actor,
    State(app): State<App>,
    Path(device): Path<String>,
    Json(input): Json<KeyInput>,
) -> Result<(StatusCode, Json<KeyView>), ApiError> {
    actor.admin()?;
    if !valid_id(&device) || !valid_key(&input.public_key) {
        return Err(ApiError::bad(
            "expected device ID and nonzero lowercase 64-hex public key",
        ));
    }
    #[cfg(feature = "postgres-storage")]
    if let Some(mut db) = app.pg().await? {
        let (created, view) =
            storage::postgres::register_recovery_key(&mut db, &device, &input.public_key).await?;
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
    let version: i64 = tx.query_row("PRAGMA user_version", [], |r| r.get(0))?;
    if version != 5 {
        return Err(UNAVAILABLE);
    }
    let group: String = tx
        .query_row("SELECT group_id FROM devices WHERE id=?1", [&device], |r| {
            r.get(0)
        })
        .optional()?
        .ok_or_else(ApiError::missing)?;
    let active: bool = tx.query_row("SELECT EXISTS(SELECT 1 FROM identities i WHERE i.id=?1 AND i.group_id=?2 AND i.role='agent' AND NOT EXISTS(SELECT 1 FROM revoked_agent_keys r WHERE r.digest=i.digest))",params![device,group],|r|r.get(0))?;
    if !active {
        return Err(INACTIVE);
    }
    if let Some((key, at)) = tx
        .query_row(
            "SELECT public_key,registered_at FROM recovery_provider_keys WHERE device_id=?1",
            [&device],
            |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?)),
        )
        .optional()?
    {
        if key != input.public_key {
            return Err(PINNED);
        }
        tx.commit()?;
        return Ok((
            StatusCode::OK,
            Json(KeyView {
                device,
                public_key: key,
                registered_at: at,
            }),
        ));
    }
    if tx.query_row(
        "SELECT EXISTS(SELECT 1 FROM recovery_provider_keys WHERE public_key=?1)",
        [&input.public_key],
        |r| r.get::<_, bool>(0),
    )? {
        return Err(REUSED);
    }
    let now: i64 = tx.query_row("SELECT unixepoch()", [], |r| r.get(0))?;
    tx.execute(
        "INSERT INTO recovery_provider_keys(device_id,public_key,registered_at) VALUES(?1,?2,?3)",
        params![device, input.public_key, now],
    )?;
    event(
        &tx,
        &group,
        &actor,
        "recovery.key_registered",
        &device,
        None,
    )?;
    tx.commit()?;
    Ok((
        StatusCode::CREATED,
        Json(KeyView {
            device,
            public_key: input.public_key,
            registered_at: now,
        }),
    ))
}
