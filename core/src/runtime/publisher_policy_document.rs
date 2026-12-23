//! A root-owned policy and its bounded successful transition receipts in one
//! regular file. No network operations, no credentials, no group dependency.
//! This validates structure and hash linkage, not tamper resistance against root.
use super::{read_root_policy, Policy, TrustStore, MAX_POLICY};
use crate::module_bundle::decode_hex;
use serde::{Deserialize, Serialize};
use std::path::Path;

const MAX_DOCUMENT: usize = 262_144;
const MAX_HISTORY: usize = 128;

#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct PolicyEvent {
    revision: u64,
    at: u64,
    source: String,
    reason: String,
    from_sha256: String,
    to_sha256: String,
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Envelope {
    schema: u8,
    revision: u64,
    policy: Policy,
    history: Vec<PolicyEvent>,
}

#[derive(Clone)]
pub(crate) struct PolicyDocument {
    policy: Policy,
    history: Vec<PolicyEvent>,
    file_sha256: String,
}

fn hash(bytes: &[u8]) -> String {
    ring::digest::digest(&ring::digest::SHA256, bytes)
        .as_ref()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}
fn canonical(policy: &Policy) -> Result<Vec<u8>, &'static str> {
    let bytes = serde_json::to_vec(policy).map_err(|_| "cannot serialize publisher policy")?;
    if bytes.len() > MAX_POLICY {
        return Err("publisher policy exceeds size bound");
    }
    Ok(bytes)
}
fn valid_reason(reason: &str) -> bool {
    !reason.is_empty()
        && reason.len() <= 256
        && reason.trim() == reason
        && !reason.chars().any(char::is_control)
}
fn valid_hash(value: &str) -> bool {
    decode_hex::<32>(value).is_some_and(|h| h != [0; 32])
}

impl PolicyDocument {
    pub(crate) fn parse(bytes: &[u8]) -> Result<Self, &'static str> {
        if bytes.len() > MAX_DOCUMENT {
            return Err("publisher policy document exceeds size bound");
        }
        let (policy, history) = match serde_json::from_slice::<Envelope>(bytes) {
            Ok(env) => {
                if env.schema != 1
                    || env.history.is_empty()
                    || env.history.len() > MAX_HISTORY
                    || env.revision != env.history.len() as u64
                {
                    return Err("invalid publisher policy revision envelope");
                }
                let mut previous = None;
                for (index, event) in env.history.iter().enumerate() {
                    if event.revision != index as u64 + 1
                        || event.at == 0
                        || event.source != "local_admin"
                        || !valid_reason(&event.reason)
                        || !valid_hash(&event.from_sha256)
                        || !valid_hash(&event.to_sha256)
                        || event.from_sha256 == event.to_sha256
                        || previous.is_some_and(|p: &str| p != event.from_sha256)
                    {
                        return Err("invalid publisher policy history chain");
                    }
                    previous = Some(event.to_sha256.as_str());
                }
                if previous != Some(hash(&canonical(&env.policy)?).as_str()) {
                    return Err("publisher policy history does not match current policy");
                }
                (env.policy, env.history)
            }
            Err(_) => {
                if bytes.len() > MAX_POLICY {
                    return Err("publisher policy exceeds size bound");
                }
                let policy = serde_json::from_slice::<Policy>(bytes)
                    .map_err(|_| "invalid publisher policy document")?;
                (policy, Vec::new())
            }
        };
        TrustStore::from_policy(policy.clone())?;
        canonical(&policy)?;
        Ok(Self {
            policy,
            history,
            file_sha256: hash(bytes),
        })
    }

    pub(crate) fn read(path: &Path) -> Result<Self, &'static str> {
        Self::parse(&read_root_policy(path, MAX_DOCUMENT)?)
    }

    pub(crate) fn trust(&self) -> Result<TrustStore, &'static str> {
        TrustStore::from_policy(self.policy.clone())
    }

    pub(crate) fn policy_sha256(&self) -> String {
        // Parsing and construction already enforce bounded serializable policy.
        hash(&canonical(&self.policy).expect("validated policy"))
    }

    pub(crate) fn file_sha256(&self) -> &str {
        &self.file_sha256
    }
    pub(crate) fn history(&self) -> &[PolicyEvent] {
        &self.history
    }

    pub(crate) fn updated(
        &self,
        candidate: &Self,
        reason: &str,
        at: u64,
    ) -> Result<Self, &'static str> {
        if !candidate.history.is_empty() {
            return Err("candidate must be a plain policy, not imported history");
        }
        if !valid_reason(reason) || at == 0 {
            return Err("invalid publisher policy update reason or time");
        }
        let from = self.policy_sha256();
        let to = candidate.policy_sha256();
        if from == to {
            return Ok(self.clone());
        }
        if self.history.len() >= MAX_HISTORY {
            return Err("policy history capacity reached; refusing to discard receipts");
        }
        let mut history = self.history.clone();
        history.push(PolicyEvent {
            revision: history.len() as u64 + 1,
            at,
            source: "local_admin".into(),
            reason: reason.into(),
            from_sha256: from,
            to_sha256: to,
        });
        let mut updated = Self {
            policy: candidate.policy.clone(),
            history,
            file_sha256: String::new(),
        };
        let bytes = updated.encode()?;
        updated.file_sha256 = hash(&bytes);
        Ok(updated)
    }

    pub(crate) fn encode(&self) -> Result<Vec<u8>, &'static str> {
        let bytes = if self.history.is_empty() {
            canonical(&self.policy)?
        } else {
            serde_json::to_vec(&Envelope {
                schema: 1,
                revision: self.history.len() as u64,
                policy: self.policy.clone(),
                history: self.history.clone(),
            })
            .map_err(|_| "cannot serialize publisher policy revision")?
        };
        if bytes.len() > MAX_DOCUMENT {
            return Err("publisher policy document capacity reached");
        }
        Ok(bytes)
    }
}

/// Lock the real root-owned parent directory instead of the policy inode,
/// because the active regular policy file is atomically replaced. A configured
/// server holds the shared lock until it stops; local apply requires exclusive.
pub(crate) fn lock_directory(path: &Path, exclusive: bool) -> Result<std::fs::File, &'static str> {
    use std::os::fd::AsRawFd;
    // Validate all ancestors and file type before opening the directory.
    PolicyDocument::read(path)?;
    let parent = path.parent().ok_or("policy directory missing")?;
    let lock = std::fs::File::open(parent).map_err(|_| "cannot open policy directory lock")?;
    let mode = (if exclusive {
        libc::LOCK_EX
    } else {
        libc::LOCK_SH
    }) | libc::LOCK_NB;
    // SAFETY: the owned directory descriptor is live while calling flock.
    if unsafe { libc::flock(lock.as_raw_fd(), mode) } != 0 {
        return Err("module policy directory is in use; stop configured server before apply");
    }
    Ok(lock)
}
pub(crate) fn configured_shared_lock() -> Result<Option<std::fs::File>, &'static str> {
    std::env::var_os("STRATUM_CORE_MODULE_TRUST_FILE")
        .map(|p| lock_directory(Path::new(&p), false))
        .transpose()
}

struct Staged(std::path::PathBuf);
impl Drop for Staged {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

/// Caller holds the exclusive directory lock. A root-owned, canonical active
/// regular file is atomically replaced by a synced, protected sibling file.
pub(crate) fn publish(
    path: &Path,
    expected: &str,
    document: &PolicyDocument,
) -> Result<(), &'static str> {
    use ring::rand::{SecureRandom, SystemRandom};
    use std::{
        io::Write,
        os::unix::fs::{OpenOptionsExt, PermissionsExt},
    };
    // SAFETY: geteuid has no pointer arguments or side effects.
    if unsafe { libc::geteuid() } != 0 {
        return Err("module policy apply requires local root");
    }
    let previous = PolicyDocument::read(path)?;
    if previous.file_sha256() != expected {
        return Err("module policy revision changed; refresh the plan");
    }
    let mode = std::fs::symlink_metadata(path)
        .map_err(|_| "current policy unavailable")?
        .permissions()
        .mode()
        & 0o777;
    let parent = path.parent().ok_or("policy directory missing")?;
    let bytes = document.encode()?;
    let rng = SystemRandom::new();
    for _ in 0..4 {
        let mut random = [0u8; 16];
        rng.fill(&mut random)
            .map_err(|_| "cannot generate policy staging nonce")?;
        let name: String = random.iter().map(|b| format!("{b:02x}")).collect();
        let temp = parent.join(format!(".stratum-policy-{name}"));
        let mut file = match std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&temp)
        {
            Ok(f) => f,
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(_) => return Err("cannot create protected policy staging file"),
        };
        let stage = Staged(temp);
        file.write_all(&bytes)
            .map_err(|_| "cannot write candidate policy")?;
        file.set_permissions(std::fs::Permissions::from_mode(mode))
            .map_err(|_| "cannot preserve policy permissions")?;
        file.sync_all()
            .map_err(|_| "cannot sync candidate policy")?;
        if PolicyDocument::read(path)?.file_sha256() != expected {
            return Err("module policy revision changed; refresh the plan");
        }
        std::fs::rename(&stage.0, path).map_err(|_| "cannot atomically replace policy")?;
        std::fs::File::open(parent)
            .and_then(|d| d.sync_all())
            .map_err(|_| {
                "policy publication durability uncertain; inspect revision before retry"
            })?;
        return Ok(());
    }
    Err("cannot allocate policy staging file")
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn document(revoked: bool) -> PolicyDocument {
        let mut value =
            json!({"publishers":[{"id":"lab","public_key":"12".repeat(32),"ids":["probe"]}]});
        if revoked {
            value["revoked_module_ids"] = json!(["probe"]);
        }
        PolicyDocument::parse(&serde_json::to_vec(&value).unwrap()).unwrap()
    }
    #[test]
    fn policy_history_refuses_capacity_and_never_truncates_old_records() {
        let plain = document(false);
        let revoked = document(true);
        let mut current = plain.clone();
        for index in 0..MAX_HISTORY {
            let next = if index % 2 == 0 { &revoked } else { &plain };
            current = current
                .updated(next, "test policy transition", index as u64 + 1)
                .unwrap();
        }
        let before = current.encode().unwrap();
        assert_eq!(current.history().len(), MAX_HISTORY);
        assert!(current
            .updated(&revoked, "next", MAX_HISTORY as u64 + 1)
            .is_err());
        assert_eq!(
            current
                .updated(&plain, "same", MAX_HISTORY as u64 + 1)
                .unwrap()
                .encode()
                .unwrap(),
            before
        );
        assert_eq!(
            PolicyDocument::parse(&before).unwrap().history().len(),
            MAX_HISTORY
        );
        assert!(plain
            .updated(
                &revoked, "
invalid", 100
            )
            .is_err());
        assert!(plain.updated(&revoked, "", 100).is_err());
        assert!(plain.updated(&revoked, "test", 0).is_err());
        // An existing managed document cannot be transplanted as another
        // machine's candidate policy, even if it has identical content.
        assert!(plain.updated(&current, "transplant", 100).is_err());
    }
}
