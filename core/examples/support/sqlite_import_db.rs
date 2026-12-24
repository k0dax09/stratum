//! Standalone synthetic fixture uses the same database validation modules.
#[path = "../../src/db/schema_fields.rs"]
mod schema_fields;
pub(crate) use schema_fields::{columns_match, unmarked_application, BASE_FIELDS};
#[path = "../../src/db/migration.rs"]
pub(crate) mod migration;
#[path = "../../src/db/sqlite_snapshot.rs"]
mod sqlite_snapshot;
#[path = "../../src/db/sqlite_version.rs"]
mod sqlite_version;
