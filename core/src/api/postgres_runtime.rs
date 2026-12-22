//! Explicit server PostgreSQL opt-in, sharing the regular router and auth.
use super::{storage::postgres as pg, *};
use tokio::{sync::MutexGuard, time::timeout};
use tokio_postgres::Client;

const WAIT: Duration = Duration::from_secs(5);

impl App {
    pub(super) async fn open_postgres(
        admin_token: &str,
    ) -> Result<Self, Box<dyn std::error::Error>> {
        if !valid_token(admin_token) {
            return Err("admin token must contain 64 hexadecimal characters".into());
        }
        let mut client = crate::postgres_local::connect("stratum-core").await?;
        timeout(WAIT, async {
            let tx = client
                .transaction()
                .await
                .map_err(|_| "PostgreSQL startup validation failed")?;
            tx.batch_execute("SET TRANSACTION READ ONLY; SET LOCAL stratum.schema_target TO '4';")
                .await
                .map_err(|_| "PostgreSQL startup validation failed")?;
            tx.batch_execute(include_str!("../../deploy/postgres/schema-check.sql"))
                .await
                .map_err(|_| "PostgreSQL schema v1 is missing or incompatible")?;
            tx.batch_execute(include_str!(
                "../../deploy/postgres/rollout-schema-check.sql"
            ))
            .await
            .map_err(|_| {
                "PostgreSQL schema v1 is missing or incompatible; rollout schema invalid"
            })?;
            if pg::credential_reserved(&tx, &fingerprint(admin_token))
                .await
                .map_err(|_| "PostgreSQL admin reservation check failed")?
            {
                return Err("admin token is already assigned to an identity");
            }
            tx.commit()
                .await
                .map_err(|_| "PostgreSQL startup validation failed")
        })
        .await
        .map_err(|_| "PostgreSQL startup validation timed out")??;
        Self::with_backend(
            Backend::Postgres(tokio::sync::Mutex::new(client)),
            admin_token,
        )
    }

    pub(super) async fn pg(&self) -> Result<Option<MutexGuard<'_, Client>>, ApiError> {
        match &self.0.db {
            Backend::Sqlite(_) => Ok(None),
            Backend::Postgres(db) => {
                let client = timeout(WAIT, db.lock())
                    .await
                    .map_err(|_| ApiError::postgres())?;
                if client.is_closed() {
                    return Err(ApiError::postgres());
                }
                Ok(Some(client))
            }
        }
    }
}

impl Actor {
    pub(super) fn pg_writer(&self) -> Result<pg::DispatchActor<'_>, ApiError> {
        match self {
            Self::Admin => Ok(pg::DispatchActor::Admin),
            Self::Scoped {
                id,
                role,
                credential,
                ..
            } if role == "operator" => Ok(pg::DispatchActor::Operator {
                id,
                digest: credential.as_ref(),
            }),
            _ => Err(ApiError::forbidden()),
        }
    }
}

impl ApiError {
    pub(super) fn postgres() -> Self {
        Self::internal("PostgreSQL operation unavailable")
    }

    pub(super) fn postgres_sql(error: &tokio_postgres::Error) -> Self {
        match error.code() {
            Some(state) => Self::internal(format_args!(
                "PostgreSQL operation failed (SQLSTATE {})",
                state.code()
            )),
            None => Self::postgres(),
        }
    }
}

impl From<tokio_postgres::Error> for ApiError {
    fn from(error: tokio_postgres::Error) -> Self {
        Self::postgres_sql(&error)
    }
}
impl From<pg::AdminStorageError> for ApiError {
    fn from(error: pg::AdminStorageError) -> Self {
        use pg::AdminStorageError::*;
        match error {
            Database(error) => Self::postgres_sql(&error),
            InvalidAction(error) => Self::internal(format_args!(
                "invalid stored PostgreSQL action ({:?})",
                error.classify()
            )),
            MissingSnapshotTarget => Self::internal("missing snapshot target for task"),
            Invalid => Self::bad("invalid identifier or credential format"),
            Missing => Self::missing(),
            Reserved => Self::conflict("credential is already assigned"),
            AlreadyExists => Self::conflict("identifier or credential is already registered"),
        }
    }
}
impl From<pg::CatalogError> for ApiError {
    fn from(error: pg::CatalogError) -> Self {
        use pg::CatalogError::*;
        match error {
            Database(error) => Self::postgres_sql(&error),
            Invalid(message) => Self::bad(message),
            Forbidden => Self::forbidden(),
            Missing => Self::missing(),
        }
    }
}
impl From<pg::DispatchError> for ApiError {
    fn from(error: pg::DispatchError) -> Self {
        use pg::DispatchError::*;
        match error {
            Database(error) => Self::postgres_sql(&error),
            Conflict(message) => Self::conflict(message),
            InvalidKey => Self::bad("invalid or missing idempotency key"),
            Forbidden => Self::forbidden(),
            Missing => Self::missing(),
        }
    }
}
impl From<pg::CredentialError> for ApiError {
    fn from(error: pg::CredentialError) -> Self {
        use pg::CredentialError::*;
        match error {
            Database(error) => Self::postgres_sql(&error),
            RandomUnavailable | InvitationCollision => Self::postgres(),
            InvalidRequest => Self::bad("invalid credential request"),
            MissingGroup | MissingDevice => Self::missing(),
            Reserved => Self::conflict("credential is already assigned"),
            AlreadyRegistered => Self::conflict("identifier or credential is already registered"),
            Unauthorized => Self::unauthorized(),
            ActiveKey => Self::conflict("device key must be revoked before reissue"),
        }
    }
}
