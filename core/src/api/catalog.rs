use axum::extract::{Query, State};
use axum::Json;
use rusqlite::{params, Connection, TransactionBehavior};
use serde::{Deserialize, Serialize};

use crate::contract::{valid_package, MAX_PACKAGES};

use super::{event, require_group, Actor, ApiError, App, GroupQuery};

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct PackageCatalog {
    pub(super) packages: Vec<String>,
}

pub(super) fn read(db: &Connection, group: &str) -> Result<Vec<String>, ApiError> {
    let mut query =
        db.prepare("SELECT name FROM group_packages WHERE group_id = ?1 ORDER BY name")?;
    let rows = query.query_map([group], |row| row.get(0))?;
    Ok(rows.collect::<Result<_, _>>()?)
}

pub(super) async fn list(
    actor: Actor,
    State(app): State<App>,
    Query(scope): Query<GroupQuery>,
) -> Result<Json<PackageCatalog>, ApiError> {
    actor.operator_group(&scope.group, false)?;
    #[cfg(feature = "postgres-storage")]
    if let Some(db) = app.pg().await? {
        return Ok(Json(
            super::storage::postgres::list_catalog(&db, &scope.group).await?,
        ));
    }
    let db = app.db()?;
    require_group(&db, &scope.group)?;
    Ok(Json(PackageCatalog {
        packages: read(&db, &scope.group)?,
    }))
}

pub(super) fn normalize(catalog: &mut PackageCatalog) -> Result<(), &'static str> {
    if catalog.packages.len() > MAX_PACKAGES
        || !catalog.packages.iter().all(|name| valid_package(name))
    {
        return Err("expected up to 8 valid package names");
    }
    catalog.packages.sort_unstable();
    if catalog.packages.windows(2).any(|pair| pair[0] == pair[1]) {
        return Err("duplicate package name");
    }

    Ok(())
}

pub(super) async fn replace(
    actor: Actor,
    State(app): State<App>,
    Query(scope): Query<GroupQuery>,
    Json(mut catalog): Json<PackageCatalog>,
) -> Result<Json<PackageCatalog>, ApiError> {
    actor.operator_group(&scope.group, true)?;
    normalize(&mut catalog).map_err(ApiError::bad)?;

    #[cfg(feature = "postgres-storage")]
    if let Some(mut db) = app.pg().await? {
        return Ok(Json(
            super::storage::postgres::replace_catalog(
                &mut db,
                actor.pg_writer()?,
                &scope.group,
                catalog,
            )
            .await?,
        ));
    }
    let mut db = app.db()?;
    let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
    require_group(&tx, &scope.group)?;
    if read(&tx, &scope.group)? != catalog.packages {
        tx.execute(
            "DELETE FROM group_packages WHERE group_id = ?1",
            [&scope.group],
        )?;
        {
            let mut insert =
                tx.prepare("INSERT INTO group_packages (group_id, name) VALUES (?1, ?2)")?;
            for name in &catalog.packages {
                insert.execute(params![scope.group, name])?;
            }
        }
        event(
            &tx,
            &scope.group,
            &actor,
            "packages.changed",
            &scope.group,
            None,
        )?;
    }
    tx.commit()?;
    Ok(Json(catalog))
}

#[cfg(test)]
mod tests {
    use axum::{
        body::{to_bytes, Body},
        http::{header, Request, StatusCode},
    };
    use serde_json::{json, Value};
    use tower::ServiceExt;

    use super::*;
    use crate::api::{fingerprint, router};

    const ADMIN: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const OPERATOR: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    const VIEWER: &str = "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";
    const AGENT: &str = "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd";
    const CLASS_A: &str = "/v1/packages?group=class-a";
    const CLASS_B: &str = "/v1/packages?group=class-b";

    fn fixture() -> App {
        let app = App::open(":memory:", ADMIN).unwrap();
        {
            let db = app.db().unwrap();
            db.execute("INSERT INTO groups VALUES ('class-a'), ('class-b')", [])
                .unwrap();
            for (role, token) in [("operator", OPERATOR), ("viewer", VIEWER), ("agent", AGENT)] {
                db.execute(
                    "INSERT INTO identities (digest, id, role, group_id)
                     VALUES (?1, ?2, ?2, 'class-a')",
                    params![fingerprint(token).as_ref(), role],
                )
                .unwrap();
            }
        }
        app
    }

    async fn request(
        app: &App,
        method: &str,
        path: &str,
        token: &str,
        body: Value,
    ) -> (StatusCode, Value) {
        let response = router(app.clone())
            .oneshot(
                Request::builder()
                    .method(method)
                    .uri(path)
                    .header(header::AUTHORIZATION, format!("Bearer {token}"))
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(body.to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        let status = response.status();
        let bytes = to_bytes(response.into_body(), 16 * 1024).await.unwrap();
        (status, serde_json::from_slice(&bytes).unwrap())
    }

    #[tokio::test]
    async fn package_catalog_respects_group_and_role_boundaries() {
        let app = fixture();
        let expected = json!({"packages": ["bash", "vim"]});
        assert_eq!(
            request(
                &app,
                "PUT",
                CLASS_A,
                OPERATOR,
                json!({"packages": ["vim", "bash"]})
            )
            .await,
            (StatusCode::OK, expected.clone())
        );
        assert_eq!(
            request(&app, "GET", CLASS_A, VIEWER, Value::Null).await,
            (StatusCode::OK, expected.clone())
        );
        for (method, path, token) in [
            ("GET", CLASS_A, AGENT),
            ("GET", CLASS_B, OPERATOR),
            ("PUT", CLASS_B, OPERATOR),
            ("PUT", CLASS_A, VIEWER),
        ] {
            assert_eq!(
                request(&app, method, path, token, json!({"packages": ["nano"]}))
                    .await
                    .0,
                StatusCode::FORBIDDEN
            );
        }
        assert_eq!(
            request(&app, "GET", CLASS_B, ADMIN, Value::Null).await,
            (StatusCode::OK, json!({"packages": []}))
        );
        assert_eq!(
            request(&app, "GET", CLASS_A, ADMIN, Value::Null).await,
            (StatusCode::OK, expected)
        );
    }

    #[tokio::test]
    async fn package_catalog_validates_the_whole_list_and_records_changes_once() {
        let app = fixture();
        let saved = json!({"packages": ["bash"]});
        for _ in 0..2 {
            assert_eq!(
                request(&app, "PUT", CLASS_A, ADMIN, saved.clone()).await.0,
                StatusCode::OK
            );
        }
        for invalid in [
            json!(["vim", "--help"]),
            json!(["vim", "vim"]),
            json!(["a", "b", "c", "d", "e", "f", "g", "h", "i"]),
        ] {
            assert_eq!(
                request(&app, "PUT", CLASS_A, ADMIN, json!({"packages": invalid}))
                    .await
                    .0,
                StatusCode::BAD_REQUEST
            );
        }
        assert_eq!(
            request(&app, "GET", CLASS_A, ADMIN, Value::Null).await,
            (StatusCode::OK, saved)
        );
        let empty = json!({"packages": []});
        assert_eq!(
            request(&app, "PUT", CLASS_A, ADMIN, empty.clone()).await,
            (StatusCode::OK, empty)
        );
        let (status, events) =
            request(&app, "GET", "/v1/events?group=class-a", ADMIN, Value::Null).await;
        assert_eq!(status, StatusCode::OK);
        let events = events.as_array().unwrap();
        assert_eq!(events.len(), 2);
        assert!(events
            .iter()
            .all(|event| event["event"] == "packages.changed"));
    }

    #[tokio::test]
    async fn package_catalog_persists_and_rolls_back_if_audit_fails() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("server.sqlite");
        let path = path.to_str().unwrap();
        let app = App::open(path, ADMIN).unwrap();
        app.db()
            .unwrap()
            .execute("INSERT INTO groups VALUES ('class-a')", [])
            .unwrap();
        let initial = json!({"packages": ["vim"]});
        assert_eq!(
            request(&app, "PUT", CLASS_A, ADMIN, initial.clone())
                .await
                .0,
            StatusCode::OK
        );
        drop(app);

        let app = App::open(path, ADMIN).unwrap();
        assert_eq!(
            request(&app, "GET", CLASS_A, ADMIN, Value::Null).await,
            (StatusCode::OK, initial.clone())
        );
        app.db()
            .unwrap()
            .execute_batch(
                "CREATE TRIGGER fail_audit BEFORE INSERT ON events
                 WHEN NEW.event = 'packages.changed'
                 BEGIN SELECT RAISE(ABORT, 'test audit failure'); END;",
            )
            .unwrap();
        assert_eq!(
            request(&app, "PUT", CLASS_A, ADMIN, json!({"packages": ["nano"]}))
                .await
                .0,
            StatusCode::INTERNAL_SERVER_ERROR
        );
        assert_eq!(
            request(&app, "GET", CLASS_A, ADMIN, Value::Null).await,
            (StatusCode::OK, initial)
        );
    }
}
