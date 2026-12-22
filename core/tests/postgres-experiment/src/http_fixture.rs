#![forbid(unsafe_code)]
#[path = "../../../src/transport.rs"]
mod transport;
mod api {
    #[derive(Clone, Copy)]
    pub struct SecureTransport;
}

use axum::{
    extract::{DefaultBodyLimit, Path, Query, State},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    routing::{get, post},
    Extension, Json, Router,
};
use postgres::Config;
use ring::digest::{digest, SHA256};
use serde::Deserialize;
use serde_json::{json, Value};
use std::{env, net::SocketAddr, path::PathBuf};
use stratum_postgres_experiment::{DeviceSummary, Error, Outcome, Store};

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn dispatch_accepts_only_single_read_only_check() {
        let good = r#"{"group":"lab","action":{"type":"package_check","package":"bash"}}"#;
        assert!(serde_json::from_str::<Dispatch>(good).is_ok());
        let bad = good.replace("package_check", "package_list_install");
        assert!(serde_json::from_str::<Dispatch>(&bad).is_err());
        let bad = good.replace(
            r#""package":"bash""#,
            r#""package":"bash","shell":"anything""#,
        );
        assert!(serde_json::from_str::<Dispatch>(&bad).is_err());
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Dispatch {
    group: String,
    action: Check,
}
#[derive(Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
enum Check {
    PackageCheck { package: String },
}
#[derive(Deserialize)]
struct Scope {
    group: String,
    #[serde(default)]
    after: i64,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Report {
    attempt: i64,
    outcome: Outcome,
    detail: String,
}

struct Failure(StatusCode);
impl IntoResponse for Failure {
    fn into_response(self) -> Response {
        let mut response =
            (self.0, Json(json!({"error": "fixture request rejected"}))).into_response();
        if self.0 == StatusCode::UNAUTHORIZED {
            response.headers_mut().insert(
                axum::http::header::WWW_AUTHENTICATE,
                "Bearer".parse().unwrap(),
            );
        }
        response
    }
}
impl From<Error> for Failure {
    fn from(e: Error) -> Self {
        Self(match e {
            Error::Denied => StatusCode::FORBIDDEN,
            Error::Unauthorized => StatusCode::UNAUTHORIZED,
            Error::Invalid => StatusCode::BAD_REQUEST,
            Error::Conflict => StatusCode::CONFLICT,
            Error::Missing => StatusCode::NOT_FOUND,
            Error::Database(_) => StatusCode::INTERNAL_SERVER_ERROR,
        })
    }
}
fn credential(headers: &HeaderMap) -> Result<ring::digest::Digest, Failure> {
    let value = headers
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|x| x.to_str().ok())
        .and_then(|x| x.strip_prefix("Bearer "))
        .filter(|x| x.len() == 64 && x.bytes().all(|b| b.is_ascii_hexdigit()))
        .ok_or(Failure(StatusCode::UNAUTHORIZED))?;
    Ok(digest(&SHA256, value.as_bytes()))
}
async fn work<T: Send + 'static>(
    cfg: Config,
    who: ring::digest::Digest,
    f: impl FnOnce(&mut Store) -> Result<T, Error> + Send + 'static,
) -> Result<T, Failure> {
    tokio::task::spawn_blocking(move || {
        let mut db = Store::connect(&cfg).map_err(Failure::from)?;
        if !db.credential_known(who.as_ref()).map_err(Failure::from)? {
            return Err(Failure(StatusCode::UNAUTHORIZED));
        }
        f(&mut db).map_err(Failure::from)
    })
    .await
    .map_err(|_| Failure(StatusCode::INTERNAL_SERVER_ERROR))?
}
async fn dispatch(
    State(cfg): State<Config>,
    headers: HeaderMap,
    Json(input): Json<Dispatch>,
) -> Result<Response, Failure> {
    let who = credential(&headers)?;
    let key = headers
        .get("idempotency-key")
        .and_then(|x| x.to_str().ok())
        .ok_or(Failure(StatusCode::BAD_REQUEST))?
        .to_owned();
    let Check::PackageCheck { package } = input.action;
    let batch = work(cfg, who, move |db| {
        db.enqueue(who.as_ref(), &input.group, &key, &package)
    })
    .await?;
    let status = if batch.created {
        StatusCode::CREATED
    } else {
        StatusCode::OK
    };
    Ok((
        status,
        Json(json!({"batch_id":batch.batch,"task_ids":[batch.task]})),
    )
        .into_response())
}
async fn groups(
    State(cfg): State<Config>,
    headers: HeaderMap,
) -> Result<Json<Vec<String>>, Failure> {
    let who = credential(&headers)?;
    Ok(Json(
        work(cfg, who, move |db| db.groups(who.as_ref())).await?,
    ))
}

async fn devices(
    State(cfg): State<Config>,
    headers: HeaderMap,
    Query(scope): Query<Scope>,
) -> Result<Json<Vec<DeviceSummary>>, Failure> {
    let who = credential(&headers)?;
    Ok(Json(
        work(cfg, who, move |db| db.devices(who.as_ref(), &scope.group)).await?,
    ))
}

async fn device_card(
    State(cfg): State<Config>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Query(scope): Query<Scope>,
) -> Result<Json<Value>, Failure> {
    let who = credential(&headers)?;
    Ok(Json(
        work(cfg, who, move |db| {
            db.device_card(who.as_ref(), &scope.group, &id)
        })
        .await?,
    ))
}

async fn history(
    State(cfg): State<Config>,
    headers: HeaderMap,
    Query(scope): Query<Scope>,
) -> Result<Json<Vec<Value>>, Failure> {
    let who = credential(&headers)?;
    let rows = work(cfg, who, move |db| {
        db.history(who.as_ref(), &scope.group, scope.after)
    })
    .await?;
    Ok(Json(rows.into_iter().map(|r| json!({"id":r.task,"batch_id":r.batch,"status":r.status,"attempt":r.attempt,"detail":r.detail})).collect()))
}
async fn claim(State(cfg): State<Config>, headers: HeaderMap) -> Result<Response, Failure> {
    let who = credential(&headers)?;
    let lease = work(cfg, who, move |db| db.claim(who.as_ref())).await?;
    Ok(match lease {
        Some(l) => Json(
            json!({"id":l.task,"attempt":l.attempt,"lease_until":l.lease_until,
            "action":{"type":"package_check","package":l.package}}),
        )
        .into_response(),
        None => StatusCode::NO_CONTENT.into_response(),
    })
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct EnrollInput {
    token: String,
}

async fn enroll(
    State(cfg): State<Config>,
    secure: Option<Extension<api::SecureTransport>>,
    headers: HeaderMap,
    Json(input): Json<EnrollInput>,
) -> Result<StatusCode, Failure> {
    if secure.is_none() {
        return Err(Failure(StatusCode::FORBIDDEN));
    }
    let invitation = credential(&headers)?;
    if input.token.len() != 64 || !input.token.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(Failure(StatusCode::BAD_REQUEST));
    }
    let key = digest(&SHA256, input.token.as_bytes());
    let created = tokio::task::spawn_blocking(move || {
        Store::connect(&cfg)?.enroll(invitation.as_ref(), key.as_ref())
    })
    .await
    .map_err(|_| Failure(StatusCode::INTERNAL_SERVER_ERROR))??;
    Ok(if created {
        StatusCode::CREATED
    } else {
        StatusCode::OK
    })
}

async fn apply(
    State(cfg): State<Config>,
    headers: HeaderMap,
    Path(id): Path<i64>,
    Json(report): Json<Report>,
) -> Result<StatusCode, Failure> {
    let who = credential(&headers)?;
    work(cfg, who, move |db| {
        db.report(
            who.as_ref(),
            id,
            report.attempt,
            report.outcome,
            &report.detail,
        )
    })
    .await?;
    Ok(StatusCode::NO_CONTENT)
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    if std::fs::read_to_string("/etc/os-release")?
        .lines()
        .all(|l| l != "ALT_BRANCH_ID=\"p11\"")
    {
        return Err("requires disposable ALT p11 fixture".into());
    }
    let root =
        PathBuf::from(env::var_os("STRATUM_PG_FIXTURE_DIR").ok_or("fixture not configured")?);
    let mut config = Config::new();
    config
        .host_path(root.join("socket"))
        .port(5432)
        .user("stratum_experiment")
        .dbname("stratum_experiment")
        .password(env::var("STRATUM_PG_TEST_PASSWORD")?);
    let addr: SocketAddr = "127.0.0.1:4986".parse()?;
    let tls = transport::server_tls(addr)?.ok_or("fixture requires TLS")?;
    let app = Router::new()
        .route("/v1/groups", get(groups))
        .route("/v1/devices", get(devices))
        .route("/v1/devices/{id}", get(device_card))
        .route("/v1/tasks", post(dispatch).get(history))
        .route("/v1/agent/enroll", post(enroll))
        .route("/v1/agent/claim", post(claim))
        .route("/v1/agent/tasks/{id}/report", post(apply))
        .layer(DefaultBodyLimit::max(16 * 1024))
        .with_state(config);
    transport::serve(addr, app, Some(tls)).await?;
    Ok(())
}
