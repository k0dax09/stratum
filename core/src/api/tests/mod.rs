//! Public HTTP contract fixtures shared by scenario-focused integration tests.
mod admin_openapi;
mod authorization;
mod headers;
mod module_observations;
mod module_observations_perf;
mod module_registry;
mod modules;
mod packages;
mod policy_observations_perf;
mod queue;
mod rollouts;
mod scripts;

use super::*;
use axum::{
    body::{to_bytes, Body},
    http::Request,
    Extension,
};
use tower::ServiceExt;

const ADMIN: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const OPERATOR: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
const VIEWER: &str = "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";
const DEVICE_A: &str = "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd";
const DEVICE_B: &str = "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee";

async fn request(
    app: &App,
    method: &str,
    path: &str,
    token: &str,
    body: Value,
    key: Option<&str>,
) -> (StatusCode, Value) {
    send(
        router(app.clone()).layer(Extension(SecureTransport)),
        method,
        path,
        token,
        body,
        key,
    )
    .await
}

async fn send(
    app: Router,
    method: &str,
    path: &str,
    token: &str,
    body: Value,
    key: Option<&str>,
) -> (StatusCode, Value) {
    let mut request = Request::builder()
        .method(method)
        .uri(path)
        .header(header::AUTHORIZATION, format!("Bearer {token}"))
        .header(header::CONTENT_TYPE, "application/json");
    if let Some(key) = key {
        request = request.header("idempotency-key", key);
    }
    let body = if body.is_null() {
        Body::empty()
    } else {
        Body::from(body.to_string())
    };
    let response = app.oneshot(request.body(body).unwrap()).await.unwrap();
    let status = response.status();
    let bytes = to_bytes(response.into_body(), 128 * 1024).await.unwrap();
    let data = if bytes.is_empty() {
        Value::Null
    } else {
        serde_json::from_slice(&bytes).unwrap()
    };
    (status, data)
}

async fn fixture(app: &App) {
    for group in ["class-a", "class-b"] {
        assert_eq!(
            request(app, "POST", "/v1/groups", ADMIN, json!({"id": group}), None)
                .await
                .0,
            StatusCode::CREATED
        );
    }
    for (id, group, token) in [("pc-a", "class-a", DEVICE_A), ("pc-b", "class-b", DEVICE_B)] {
        assert_eq!(
            request(
                app,
                "POST",
                "/v1/devices",
                ADMIN,
                json!({"id": id, "group": group, "token": token}),
                None
            )
            .await
            .0,
            StatusCode::CREATED
        );
    }
    for (id, role, token) in [("alice", "operator", OPERATOR), ("bob", "viewer", VIEWER)] {
        assert_eq!(
            request(
                app,
                "POST",
                "/v1/operators",
                ADMIN,
                json!({"id": id, "role": role, "group": "class-a", "token": token}),
                None
            )
            .await
            .0,
            StatusCode::CREATED
        );
    }
}

fn action(group: &str, label: &str) -> Value {
    json!({"group": group, "action": {"type": "device_label", "label": label}})
}
