//! Signed managed module catalog, capability policy and installation store.
pub(crate) mod admission;
pub(crate) mod admission_journal;
pub(crate) mod agent_trust_plan;
pub(crate) mod bundle;
pub(crate) mod capabilities;
pub(crate) mod catalog;
pub(crate) mod observation;
pub(crate) mod package;
pub(crate) mod trust_apply;
pub(crate) mod trust_plan;

pub(crate) mod registry_cache;
pub(crate) mod registry_index;
pub(crate) mod registry_transport;
