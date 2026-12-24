//! Canonical base server fields and SQLite recognition helpers for both roles.
pub(crate) const BASE_FIELDS: [(&str, &str); 10] = [
    ("groups", "id"),
    ("group_packages", "group_id,name"),
    ("devices", "id,group_id,last_seen_at"),
    ("batches", "id,actor,request_key,group_id,action"),
    (
        "tasks",
        "id,batch_id,device_id,status,attempt,lease_until,detail",
    ),
    ("events", "id,group_id,actor,event,object,attempt,at"),
    ("identities", "digest,id,role,group_id"),
    (
        "invitations",
        "digest,device_id,group_id,expires_at,redeemed_digest",
    ),
    ("revoked_agent_keys", "digest"),
    ("key_reissue_invitations", "digest,superseded"),
];

/// Existing Stratum schemas (server and agent) leave application_id unset.
/// A nonzero marker identifies a different application or an unsupported
/// future format. Never clear that marker or initialize its tables.
pub(crate) fn unmarked_application(db: &rusqlite::Connection) -> rusqlite::Result<bool> {
    let id: i64 = db.query_row("PRAGMA application_id", [], |row| row.get(0))?;
    Ok(id == 0)
}

/// Exact ordinary columns, including detection of generated/hidden additions.
/// This is a schema-shape check, not an integrity or authenticity attestation.
pub(crate) fn columns_match(
    db: &rusqlite::Connection,
    table: &str,
    fields: &[&str],
) -> rusqlite::Result<bool> {
    let mut stmt = db.prepare("SELECT name,hidden FROM pragma_table_xinfo(?1)")?;
    let columns = stmt
        .query_map([table], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, i64>(1)?))
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    Ok(columns.len() == fields.len()
        && columns
            .iter()
            .all(|(name, hidden)| *hidden == 0 && fields.contains(&name.as_str())))
}
