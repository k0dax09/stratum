//! Explicit lab-only signing key: distinct from TLS and enrolled credentials.
//! Read only an independent owner-private seed, never print it. The signer is
//! invoked only on a committed V7 issued assignment.
use crate::service_operations_contract::AssignmentWire;
use ring::signature::{Ed25519KeyPair, KeyPair};
use std::{
    fs::{self, OpenOptions},
    io::Read,
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::{Component, Path},
};
pub(super) struct Signer(Ed25519KeyPair);
impl Signer {
    pub(super) fn load(path: &Path) -> Result<Self, &'static str> {
        if !path.is_absolute()
            || path
                .components()
                .any(|c| matches!(c, Component::ParentDir | Component::CurDir))
        {
            return Err("lease signing key requires absolute canonical path");
        }
        let uid = unsafe { libc::geteuid() };
        let mut parent = path.parent();
        while let Some(dir) = parent {
            let m = fs::symlink_metadata(dir).map_err(|_| "unsafe lease signing key directory")?;
            if !m.is_dir() || (m.uid() != 0 && m.uid() != uid) || m.mode() & 0o022 != 0 {
                return Err("unsafe lease signing key directory");
            }
            parent = dir.parent();
        }
        let f = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
            .open(path)
            .map_err(|_| "lease signing key unavailable")?;
        let m = f.metadata().map_err(|_| "lease signing key unavailable")?;
        if !m.is_file()
            || m.uid() != uid
            || m.mode() & 0o777 != 0o600
            || m.nlink() != 1
            || m.len() != 32
        {
            return Err("lease signing key must be private independent 32-byte seed");
        }
        let mut bytes = Vec::new();
        f.take(33)
            .read_to_end(&mut bytes)
            .map_err(|_| "lease signing key unavailable")?;
        let seed: [u8; 32] = bytes
            .as_slice()
            .try_into()
            .map_err(|_| "invalid lease signing key")?;
        if seed == [0; 32] {
            return Err("invalid lease signing key");
        }
        let key =
            Ed25519KeyPair::from_seed_unchecked(&seed).map_err(|_| "invalid lease signing key")?;
        Ok(Self(key))
    }
    pub(super) fn sign(&self, assignment: &AssignmentWire) -> Result<String, &'static str> {
        assignment.unsigned_lease()?.sign(&self.0)?.encode()
    }
    pub(super) fn public(&self) -> String {
        stratum_service_lease::hex_string(self.0.public_key().as_ref())
    }
}
pub(crate) fn public_key(path: &Path) -> Result<String, &'static str> {
    Ok(Signer::load(path)?.public())
}
