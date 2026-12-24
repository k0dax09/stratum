//! Parse protocol headers whose interpretation must be unambiguous.
use axum::http::{HeaderMap, HeaderValue};

#[derive(Debug)]
pub(super) struct RepeatedHeader;

/// Unlike HeaderMap::get, this never silently chooses the first value.
/// Repeated identical values are also ambiguous at protocol boundaries.
pub(super) fn single_header<'a>(
    headers: &'a HeaderMap,
    name: &str,
) -> Result<Option<&'a HeaderValue>, RepeatedHeader> {
    let values = headers.get_all(name);
    let mut iter = values.iter();
    let first = iter.next();
    if iter.next().is_some() {
        Err(RepeatedHeader)
    } else {
        Ok(first)
    }
}
