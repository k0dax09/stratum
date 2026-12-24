//! Durable per-action identity. No pruning, recovery execution or overwrite of
//! a different request. A pending intent is forever uncertain until reviewed.
use crate::{hex_id, parse_request, Control, Observation, Outcome, Request, Result, MAX_FRAME};
use std::{
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    os::{
        fd::AsRawFd,
        unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
    },
    path::{Path, PathBuf},
};
const MAX_RECORDS: usize = 1024;
const MAX_RECORD: usize = MAX_FRAME * 2 + 32;

pub struct Record {
    pub request: Control,
    pub outcome: Option<Outcome>,
}
pub struct Journal {
    path: PathBuf,
    directory: File,
    owner: u32,
}
fn private_file(meta: &fs::Metadata, owner: u32) -> bool {
    meta.is_file() && meta.uid() == owner && meta.mode() & 0o777 == 0o600 && meta.nlink() == 1
}
impl Journal {
    pub fn open(path: &Path, owner: u32) -> Result<Self> {
        let m = fs::symlink_metadata(path).map_err(|_| "journal_unavailable")?;
        let directory = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(path)
            .map_err(|_| "journal_unavailable")?;
        let opened = directory.metadata().map_err(|_| "journal_unavailable")?;
        if !m.is_dir()
            || m.uid() != owner
            || m.mode() & 0o777 != 0o700
            || m.ino() != opened.ino()
            || m.dev() != opened.dev()
        {
            return Err("unsafe_journal");
        }
        // One independent helper process per socket. Lock directory across
        // lookup, precondition, durable intent, invocation and final receipt.
        if unsafe { libc::flock(directory.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
            return Err("busy");
        }
        Ok(Self {
            path: PathBuf::from(format!("/proc/self/fd/{}", directory.as_raw_fd())),
            directory,
            owner,
        })
    }
    fn target(&self, id: &str) -> Result<PathBuf> {
        if !hex_id(id) {
            return Err("invalid_action_id");
        }
        Ok(self.path.join(id))
    }
    pub fn get(&self, id: &str) -> Result<Option<Record>> {
        let file = match OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
            .open(self.target(id)?)
        {
            Ok(file) => file,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(_) => return Err("journal_unavailable"),
        };
        if !private_file(
            &file.metadata().map_err(|_| "journal_unavailable")?,
            self.owner,
        ) {
            return Err("unsafe_journal");
        }
        let mut raw = String::new();
        file.take((MAX_RECORD + 1) as u64)
            .read_to_string(&mut raw)
            .map_err(|_| "invalid_record")?;
        if raw.len() > MAX_RECORD {
            return Err("invalid_record");
        }
        let (state, rest) = raw.split_once('\n').ok_or("invalid_record")?;
        let (request, receipt) = rest.split_once('\n').ok_or("invalid_record")?;
        let Request::Control(request) = parse_request(format!("{request}\n").as_bytes())? else {
            return Err("invalid_record");
        };
        if request.id != id {
            return Err("invalid_record");
        }
        let outcome = match state {
            "pending" if receipt.is_empty() => None,
            "uncertain" if receipt.is_empty() => Some(Outcome::Uncertain),
            "done" => {
                let text = receipt
                    .strip_prefix("OK\t")
                    .and_then(|v| v.strip_suffix('\n'))
                    .ok_or("invalid_record")?;
                let fields: Vec<_> = text.split('\t').collect();
                let after = Observation::parse(&fields)?;
                if !request.confirms(&after) {
                    return Err("invalid_record");
                }
                Some(Outcome::Done(after))
            }
            _ => return Err("invalid_record"),
        };
        Ok(Some(Record { request, outcome }))
    }
    pub fn prepare(&self, request: &Control) -> Result<()> {
        let mut count = 0;
        for item in fs::read_dir(&self.path).map_err(|_| "journal_unavailable")? {
            let item = item.map_err(|_| "journal_unavailable")?;
            if !hex_id(&item.file_name().to_string_lossy()) {
                return Err("journal_needs_review");
            }
            count += 1;
            if count >= MAX_RECORDS {
                return Err("journal_full");
            }
        }
        let mut f = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(self.target(&request.id)?)
            .map_err(|_| "journal_unavailable")?;
        f.set_permissions(fs::Permissions::from_mode(0o600))
            .map_err(|_| "journal_unavailable")?;
        if !private_file(
            &f.metadata().map_err(|_| "journal_unavailable")?,
            self.owner,
        ) {
            return Err("unsafe_journal");
        }
        f.write_all(format!("pending\n{}", request.encode()?).as_bytes())
            .and_then(|_| f.sync_all())
            .and_then(|_| self.directory.sync_all())
            .map_err(|_| "journal_unavailable")
    }
    pub fn finish(&self, request: &Control, outcome: &Outcome) -> Result<()> {
        let previous = self.get(&request.id)?.ok_or("journal_unavailable")?;
        if previous.request != *request || previous.outcome.is_some() {
            return Err("invalid_record");
        }
        let name = self.path.join(format!(".{}-final", request.id));
        let mut f = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(&name)
            .map_err(|_| "journal_unavailable")?;
        f.set_permissions(fs::Permissions::from_mode(0o600))
            .map_err(|_| "journal_unavailable")?;
        if !private_file(
            &f.metadata().map_err(|_| "journal_unavailable")?,
            self.owner,
        ) {
            return Err("unsafe_journal");
        }
        let contents = match outcome {
            Outcome::Done(_) => format!("done\n{}{}", request.encode()?, outcome.encode()),
            Outcome::Uncertain => format!("uncertain\n{}", request.encode()?),
        };
        f.write_all(contents.as_bytes())
            .and_then(|_| f.sync_all())
            .map_err(|_| "journal_unavailable")?;
        drop(f);
        fs::rename(&name, self.target(&request.id)?)
            .and_then(|_| self.directory.sync_all())
            .map_err(|_| "journal_unavailable")
    }
}
