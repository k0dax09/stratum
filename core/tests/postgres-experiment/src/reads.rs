//! Read-only scoped operator/viewer subset; no administrator credential.
use crate::{Error, Store};
use serde::Serialize;
use serde_json::{json, Value};

#[derive(Serialize)]
pub struct DeviceSummary {
    id: String,
    last_seen_at: Option<i64>,
}

impl Store {
    fn read_scope(&mut self, digest: &[u8]) -> Result<String, Error> {
        let row = self
            .db
            .query_opt(
                "SELECT i.role, i.group_id FROM identities i WHERE i.digest=$1
                 AND NOT EXISTS (SELECT 1 FROM revoked_agent_keys r WHERE r.digest=i.digest)",
                &[&digest],
            )?
            .ok_or(Error::Unauthorized)?;
        let role: String = row.get(0);
        if !matches!(role.as_str(), "viewer" | "operator") {
            return Err(Error::Denied);
        }
        Ok(row.get(1))
    }

    fn require_read_scope(&mut self, digest: &[u8], group: &str) -> Result<(), Error> {
        if self.read_scope(digest)? != group {
            return Err(Error::Denied);
        }
        Ok(())
    }

    pub fn groups(&mut self, digest: &[u8]) -> Result<Vec<String>, Error> {
        Ok(vec![self.read_scope(digest)?])
    }

    pub fn devices(&mut self, digest: &[u8], group: &str) -> Result<Vec<DeviceSummary>, Error> {
        self.require_read_scope(digest, group)?;
        // The identity's group exists by foreign key; an empty group is valid.
        Ok(self
            .db
            .query(
                "SELECT id, last_seen_at FROM devices WHERE group_id=$1 ORDER BY id",
                &[&group],
            )?
            .into_iter()
            .map(|row| DeviceSummary {
                id: row.get(0),
                last_seen_at: row.get(1),
            })
            .collect())
    }

    pub fn device_card(&mut self, digest: &[u8], group: &str, id: &str) -> Result<Value, Error> {
        self.require_read_scope(digest, group)?;
        if id.is_empty()
            || id.len() > 64
            || !id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
        {
            return Err(Error::Invalid);
        }

        let row = self
            .db
            .query_opt(
                "SELECT d.last_seen_at,
                    (SELECT t.detail FROM tasks t JOIN batches b ON b.id=t.batch_id
                     WHERE t.device_id=d.id AND b.group_id=d.group_id AND t.status='applied'
                       AND b.action::json ->> 'type'='os_release' ORDER BY t.id DESC LIMIT 1),
                    (SELECT t.detail FROM tasks t JOIN batches b ON b.id=t.batch_id
                     WHERE t.device_id=d.id AND b.group_id=d.group_id AND t.status='applied'
                       AND b.action::json ->> 'type'='inventory' ORDER BY t.id DESC LIMIT 1)
                 FROM devices d WHERE d.id=$1 AND d.group_id=$2",
                &[&id, &group],
            )?
            .ok_or(Error::Missing)?;
        let last_seen_at: Option<i64> = row.get(0);
        let last_known_os: Option<String> = row.get(1);
        let detail: Option<String> = row.get(2);
        let last_inventory = detail.and_then(|raw| serde_json::from_str::<Value>(&raw).ok());
        Ok(json!({
            "id": id,
            "group": group,
            "last_seen_at": last_seen_at,
            "last_known_os": last_known_os,
            "last_inventory": last_inventory
        }))
    }
}
