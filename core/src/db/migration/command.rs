use crate::migration::{hex, Plan, GATES, TABLES, TEMP};
use std::path::Path;

pub(crate) fn run(path: &Path, apply: bool) -> Result<(), Box<dyn std::error::Error>> {
    let plan = Plan::read(path)?;
    if !apply {
        for (table, _) in TABLES {
            println!(
                "{table}: {} row(s)",
                plan.data[table].as_array().expect("table rows").len()
            );
        }
        println!("Plan only: PostgreSQL not contacted; no changes made. Use --apply for an initialized empty v1 database.");
        return Ok(());
    }
    let token = std::env::var("STRATUM_CORE_ADMIN_TOKEN")
        .map_err(|_| "STRATUM_CORE_ADMIN_TOKEN is required for reservation validation")?;
    if !crate::api::valid_token(&token) {
        return Err("invalid configured admin token".into());
    }
    let admin_digest = format!(
        "\\x{}",
        hex(ring::digest::digest(&ring::digest::SHA256, token.as_bytes()).as_ref())
    );
    if ["identities", "invitations"].into_iter().any(|table| {
        plan.data[table]
            .as_array()
            .unwrap()
            .iter()
            .any(|row| row["digest"].as_str() == Some(&admin_digest))
    }) {
        return Err("configured admin token is already reserved in the snapshot".into());
    }
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?
        .block_on(apply_plan(plan))
}

async fn apply_plan(plan: Plan) -> Result<(), Box<dyn std::error::Error>> {
    let mut db = crate::postgres_local::connect("stratum-migrate-sqlite").await?;
    let tx = db
        .transaction()
        .await
        .map_err(|_| "could not begin PostgreSQL migration")?;
    tx.batch_execute("SET LOCAL search_path=pg_catalog,public; SET LOCAL bytea_output='hex'; SET LOCAL log_parameter_max_length=0; SET LOCAL log_parameter_max_length_on_error=0; SET LOCAL stratum.schema_target TO '1';")
        .await.map_err(|_|"could not configure safe PostgreSQL migration session")?;
    tx.batch_execute(GATES)
        .await
        .map_err(|_| "PostgreSQL migration writer locks unavailable")?;
    tx.batch_execute(include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/deploy/postgres/schema-check.sql"
    )))
    .await
    .map_err(|_| "target is not a compatible PostgreSQL v1 schema")?;
    let live: bool = tx
        .query_one(
            "SELECT EXISTS(SELECT 1 FROM pg_stat_activity
         WHERE datname=current_database() AND application_name='stratum-core')",
            &[],
        )
        .await
        .map_err(|_| "could not verify offline PostgreSQL target")?
        .try_get(0)
        .map_err(|_| "could not verify offline PostgreSQL target")?;
    if live {
        return Err("target has a running Stratum server; stop it before migration".into());
    }
    tx.batch_execute(&plan.guard_sql()).await.map_err(|error| {
        if error
            .as_db_error()
            .is_some_and(|db| db.message() == "target is occupied")
        {
            "target is occupied; no rows imported"
        } else {
            "could not lock or validate PostgreSQL migration target"
        }
    })?;
    tx.batch_execute(TEMP)
        .await
        .map_err(|_| "could not stage PostgreSQL migration")?;
    // Bind the private data as a parameter; never put tokens, digests, or
    // inventory values into a SQL query string or diagnostic.
    tx.execute(
        "INSERT INTO import_payload VALUES ($1::text::jsonb)",
        &[&plan.payload()?],
    )
    .await
    .map_err(|_| "PostgreSQL rejected staged snapshot data; rolled back")?;
    tx.batch_execute(&plan.import_sql())
        .await
        .map_err(|_| "PostgreSQL import or row validation failed; rolled back")?;
    tx.commit().await.map_err(|_| {
        "commit acknowledgement unavailable; inspect target before attempting anything else"
    })?;
    println!("Applied SQLite snapshot to empty PostgreSQL v1 and verified imported rows.");
    Ok(())
}
