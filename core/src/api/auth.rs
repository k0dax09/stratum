//! Credential extraction and scoped actor authorization.
use super::{headers::single_header, valid_token, ApiError, App};
use axum::{
    extract::FromRequestParts,
    http::{header, request::Parts, HeaderMap},
};
use ring::digest;

pub(super) fn fingerprint(token: &str) -> digest::Digest {
    digest::digest(&digest::SHA256, token.as_bytes())
}

pub(super) enum Actor {
    Admin,
    Scoped {
        id: String,
        role: String,
        group: String,
        credential: digest::Digest,
    },
}

impl Actor {
    pub(super) fn admin(&self) -> Result<(), ApiError> {
        matches!(self, Self::Admin)
            .then_some(())
            .ok_or_else(ApiError::forbidden)
    }

    pub(super) fn operator_group(&self, target: &str, write: bool) -> Result<(), ApiError> {
        match self {
            Self::Admin => Ok(()),
            Self::Scoped { role, group, .. }
                if group == target && (role == "operator" || (!write && role == "viewer")) =>
            {
                Ok(())
            }
            _ => Err(ApiError::forbidden()),
        }
    }

    pub(super) fn agent(&self) -> Result<(&str, &str, &digest::Digest), ApiError> {
        match self {
            Self::Scoped {
                id,
                role,
                group,
                credential,
            } if role == "agent" => Ok((id, group, credential)),
            _ => Err(ApiError::forbidden()),
        }
    }

    pub(super) fn audit_id(&self) -> String {
        match self {
            Self::Admin => "admin".into(),
            Self::Scoped { id, role, .. } if role == "agent" => format!("agent/{id}"),
            Self::Scoped { id, .. } => format!("operator/{id}"),
        }
    }
}

impl FromRequestParts<App> for Actor {
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, app: &App) -> Result<Self, Self::Rejection> {
        let token = bearer_token(&parts.headers)?;

        if app.is_admin(token) {
            return Ok(Self::Admin);
        }
        let credential = fingerprint(token);
        let identity = app
            .scoped_identity(&credential)
            .await?
            .ok_or_else(ApiError::unauthorized)?;
        Ok(Self::Scoped {
            id: identity.id,
            role: identity.role,
            group: identity.group,
            credential,
        })
    }
}

pub(super) fn bearer_token(headers: &HeaderMap) -> Result<&str, ApiError> {
    single_header(headers, header::AUTHORIZATION.as_str())
        .map_err(|_| ApiError::unauthorized())?
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.strip_prefix("Bearer "))
        .filter(|token| valid_token(token))
        .ok_or_else(ApiError::unauthorized)
}
