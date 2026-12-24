//! Server schema and explicit backend migration. Agent-local state is separate.
pub(crate) const SQLITE_SCHEMA: &str = include_str!("schema.sql");
pub(crate) const SQLITE_DEVICE_GROUP_INDEX: &str = include_str!("device_group_index.sql");
pub(crate) mod sqlite_snapshot;
pub(crate) mod sqlite_version;

mod schema_fields;
pub(crate) use schema_fields::{columns_match, unmarked_application, BASE_FIELDS};

#[cfg(feature = "postgres-storage")]
pub(crate) mod migration;
#[cfg(feature = "postgres-storage")]
#[path = "migration/command.rs"]
pub(crate) mod migration_command;
#[cfg(feature = "postgres-storage")]
pub(crate) mod postgres_local;
