//! Server schema and explicit backend migration. Agent-local state is separate.
pub(crate) const SQLITE_SCHEMA: &str = include_str!("schema.sql");

#[cfg(feature = "postgres-storage")]
pub(crate) mod migration;
#[cfg(feature = "postgres-storage")]
#[path = "migration/command.rs"]
pub(crate) mod migration_command;
#[cfg(feature = "postgres-storage")]
pub(crate) mod postgres_local;
