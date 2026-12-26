//! Stable HTTP error mapping.
use super::storage;
use axum::{
    http::{header, StatusCode},
    response::{IntoResponse, Response},
    Json,
};
use rusqlite::ErrorCode;
use serde_json::json;

#[derive(Debug)]
pub(super) struct ApiError(pub(super) StatusCode, pub(super) &'static str);

impl ApiError {
    pub(super) fn internal(error: impl std::fmt::Display) -> Self {
        eprintln!("Stratum Core: {error}");
        Self(StatusCode::INTERNAL_SERVER_ERROR, "internal error")
    }

    pub(super) fn bad(message: &'static str) -> Self {
        Self(StatusCode::BAD_REQUEST, message)
    }

    pub(super) fn conflict(message: &'static str) -> Self {
        Self(StatusCode::CONFLICT, message)
    }

    pub(super) fn unauthorized() -> Self {
        Self(StatusCode::UNAUTHORIZED, "invalid bearer credential")
    }

    pub(super) fn forbidden() -> Self {
        Self(StatusCode::FORBIDDEN, "access denied")
    }

    pub(super) fn missing() -> Self {
        Self(StatusCode::NOT_FOUND, "record not found")
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let mut response = (self.0, Json(json!({ "error": self.1 }))).into_response();
        if self.0 == StatusCode::UNAUTHORIZED {
            response
                .headers_mut()
                .insert(header::WWW_AUTHENTICATE, "Bearer".parse().unwrap());
        }
        response
    }
}

impl From<rusqlite::Error> for ApiError {
    fn from(error: rusqlite::Error) -> Self {
        Self::internal(error)
    }
}

pub(super) fn registration_error(error: rusqlite::Error) -> ApiError {
    if error.sqlite_error_code() == Some(ErrorCode::ConstraintViolation) {
        ApiError::conflict("identifier or credential is already registered")
    } else {
        error.into()
    }
}

impl From<storage::TaskError> for ApiError {
    fn from(error: storage::TaskError) -> Self {
        match error {
            storage::TaskError::Sql(error) => error.into(),
            #[cfg(feature = "postgres-storage")]
            storage::TaskError::Pg(error) => Self::postgres_sql(&error),
            storage::TaskError::InvalidAction(error) => Self::internal(error),
            storage::TaskError::InvalidModuleReceipt => {
                Self::bad("module or script receipt does not match assignment")
            }
            storage::TaskError::MissingSnapshotTarget => {
                Self::internal("missing snapshot target for task")
            }
            storage::TaskError::InsecureTransport => Self::forbidden(),
            storage::TaskError::AttemptOverflow => Self::internal("attempt overflow"),
            storage::TaskError::InactiveKey => Self::unauthorized(),
            storage::TaskError::Missing => Self::missing(),
            storage::TaskError::LeaseConflict => {
                Self::conflict("report does not match the current lease")
            }
        }
    }
}

impl From<crate::tasks::dispatch::DispatchError> for ApiError {
    fn from(error: crate::tasks::dispatch::DispatchError) -> Self {
        use crate::tasks::dispatch::DispatchError;
        match error {
            DispatchError::InvalidGroupOrAction => {
                Self::bad("invalid group identifier or action payload")
            }
            DispatchError::InvalidExpectedDevices => Self::bad("invalid expected device set"),
            DispatchError::ExactSnapshotTarget => {
                Self::bad("exact update requires one explicit snapshot target")
            }
            DispatchError::GroupSnapshotTargets => {
                Self::bad("group update snapshot targets differ from expected devices")
            }
            DispatchError::Serialize(error) => Self::internal(error),
        }
    }
}

#[cfg(test)]
mod dispatch_error_wire_tests {
    use super::*;
    use crate::tasks::dispatch::DispatchError;

    #[test]
    fn domain_dispatch_errors_preserve_public_bad_request_messages() {
        for (domain, message) in [
            (
                DispatchError::InvalidGroupOrAction,
                "invalid group identifier or action payload",
            ),
            (
                DispatchError::InvalidExpectedDevices,
                "invalid expected device set",
            ),
            (
                DispatchError::ExactSnapshotTarget,
                "exact update requires one explicit snapshot target",
            ),
            (
                DispatchError::GroupSnapshotTargets,
                "group update snapshot targets differ from expected devices",
            ),
        ] {
            let err = ApiError::from(domain);
            assert_eq!(err.0, StatusCode::BAD_REQUEST);
            assert_eq!(err.1, message);
        }
    }
}
