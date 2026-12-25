//! Local OS inventory, package adapters and explicitly typed helper calls.
pub(crate) mod exact_helper;
pub(crate) mod inventory;
pub(crate) mod packages;
mod platform;
pub(crate) mod services;

pub(crate) use platform::{os_field, read_text, system_command, timed_command, timed_status};
