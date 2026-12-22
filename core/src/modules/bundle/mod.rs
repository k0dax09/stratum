//! Managed modules: signed metadata, local transactional store, and wire receipts.
mod metadata;
mod receipts;
mod store;

// The same façade is also compiled by the standalone verification fixtures.
#[allow(unused_imports)]
pub(crate) use metadata::*;
#[allow(unused_imports)]
pub(crate) use receipts::*;
#[allow(unused_imports)]
pub(crate) use store::*;
