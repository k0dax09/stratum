//! Portable single-file module transport. Reads and validates a bounded
//! envelope without executing or extracting any artifact. Publisher trust
//! is decided by the existing catalog admission operation, not by this file.
use std::{
    borrow::Cow,
    ffi::CString,
    fs::{File, OpenOptions},
    io::Read,
    os::fd::{AsRawFd, FromRawFd},
    os::unix::{ffi::OsStrExt, fs::OpenOptionsExt},
    path::{Component, Path},
};

use base64::{engine::general_purpose::STANDARD, Engine};
use serde::{Deserialize, Serialize};

use crate::module_bundle::{self, SignedRelease, MAX_ARTIFACT};

pub(crate) const MAX_PACKAGE: usize = 12 * 1024 * 1024;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PackageEnvelope<'a> {
    signed_release: SignedRelease,
    #[serde(borrow)]
    artifact_base64: Cow<'a, str>,
}

/// Captured artifact and signed metadata after bounded structural validation.
/// The private fields prevent constructing this proof from unchecked input.
/// Publisher signature and local policy are still checked by admission.
pub(crate) struct ValidatedPackage {
    signed_release: SignedRelease,
    artifact: Vec<u8>,
}

impl ValidatedPackage {
    pub(crate) fn signed_release(&self) -> &SignedRelease {
        &self.signed_release
    }

    pub(crate) fn into_parts(self) -> (SignedRelease, Vec<u8>) {
        (self.signed_release, self.artifact)
    }
}

pub(crate) fn decode(bytes: &[u8]) -> Result<ValidatedPackage, &'static str> {
    if bytes.is_empty() || bytes.len() > MAX_PACKAGE {
        return Err("invalid package size");
    }
    let envelope: PackageEnvelope =
        serde_json::from_slice(bytes).map_err(|_| "invalid package JSON envelope")?;
    if envelope.artifact_base64.len() > MAX_ARTIFACT.div_ceil(3) * 4 {
        return Err("module artifact too large");
    }
    let artifact = STANDARD
        .decode(envelope.artifact_base64.as_bytes())
        .map_err(|_| "invalid package artifact encoding")?;
    // The locked base64 STANDARD engine requires canonical padding and
    // rejects nonzero trailing bits. Do not allocate a second encoded copy.
    module_bundle::verify_artifact(&envelope.signed_release, &artifact)?;
    Ok(ValidatedPackage {
        signed_release: envelope.signed_release,
        artifact,
    })
}

pub(crate) fn validate(bytes: &[u8]) -> Result<(), &'static str> {
    decode(bytes).map(|_| ())
}

fn open_at(
    parent: &File,
    name: &std::ffi::OsStr,
    flags: libc::c_int,
) -> Result<File, &'static str> {
    let name = CString::new(name.as_bytes()).map_err(|_| "invalid package path")?;
    // SAFETY: the directory descriptor is owned and remains open for this
    // call, the pathname is a NUL-terminated single component, and a
    // successful returned descriptor is transferred to File exactly once.
    let fd = unsafe {
        libc::openat(
            parent.as_raw_fd(),
            name.as_ptr(),
            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC | flags,
        )
    };
    if fd < 0 {
        return Err("unsafe or unavailable package path");
    }
    // SAFETY: openat returned a new owned nonnegative descriptor.
    Ok(unsafe { File::from_raw_fd(fd) })
}

/// Walk each caller-selected directory component via pinned descriptors;
/// never open a symbolic link and never block on a FIFO substituted for a file.
fn open_file(path: &Path) -> Result<File, &'static str> {
    if path.extension().and_then(|value| value.to_str()) != Some("stratummod") {
        return Err("expected a .stratummod file");
    }
    let name = path.file_name().ok_or("invalid package path")?;
    let parent = path.parent().ok_or("invalid package path")?;
    let mut directory = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(if path.is_absolute() { "/" } else { "." })
        .map_err(|_| "unsafe or unavailable package directory")?;
    for component in parent.components() {
        match component {
            Component::RootDir | Component::CurDir => {}
            Component::Normal(_) | Component::ParentDir => {
                directory = open_at(&directory, component.as_os_str(), libc::O_DIRECTORY)?;
            }
            Component::Prefix(_) => return Err("invalid package path"),
        }
    }
    open_at(&directory, name, libc::O_NONBLOCK)
}

/// Capture the selected bounded regular file exactly once.
fn capture(path: &Path) -> Result<Vec<u8>, &'static str> {
    let file = open_file(path)?;
    let meta = file.metadata().map_err(|_| "cannot inspect package")?;
    if !meta.is_file() || meta.len() == 0 || meta.len() > MAX_PACKAGE as u64 {
        return Err("unsafe or oversized package file");
    }
    let mut bytes = Vec::new();
    file.take((MAX_PACKAGE + 1) as u64)
        .read_to_end(&mut bytes)
        .map_err(|_| "cannot read package")?;
    Ok(bytes)
}

/// Return only the very bytes that passed validation. Never reopen the user
/// pathname after checking it; the CLI can stream the captured bytes unchanged.
pub(crate) fn read(path: &Path) -> Result<Vec<u8>, &'static str> {
    let bytes = capture(path)?;
    validate(&bytes)?;
    Ok(bytes)
}

#[derive(Serialize)]
pub(crate) struct Inspection {
    format: &'static str,
    package_size: usize,
    package_sha256: String,
    release: module_bundle::Release,
    artifact_verification: &'static str,
    signature_verification: &'static str,
    publisher_policy: &'static str,
}

/// Offline metadata projection. Structural verification never implies that a
/// signature is valid. An explicit expected publisher and independently
/// supplied public key check the signature but do not consult server policy.
pub(crate) fn inspect(
    path: &Path,
    signer: Option<(&str, &[u8; 32])>,
) -> Result<Inspection, &'static str> {
    let bytes = capture(path)?;
    let (signed, _) = decode(&bytes)?.into_parts();
    let signature_verification = if let Some((publisher, key)) = signer {
        if !module_bundle::valid_id(publisher) || signed.release.publisher != publisher {
            return Err("package publisher does not match expected publisher");
        }
        module_bundle::verify_release(&signed, publisher, key)?;
        "verified_against_supplied_key"
    } else {
        "not_checked"
    };
    let package_sha256 = ring::digest::digest(&ring::digest::SHA256, &bytes)
        .as_ref()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    Ok(Inspection {
        format: "stratummod-v1",
        package_size: bytes.len(),
        package_sha256,
        release: signed.release,
        artifact_verification: "verified_shape_and_digest",
        signature_verification,
        publisher_policy: "not_checked",
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{json, Value};

    fn envelope(platform: &str, artifact: &[u8]) -> Value {
        let sha = ring::digest::digest(&ring::digest::SHA256, artifact)
            .as_ref()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>();
        json!({"signed_release":{"release":{"id":"probe","version":"1.0.0",
            "protocol":1,"schema":"ping","platform":platform,"publisher":"lab",
            "author":"Author","license":"MIT","permissions":[],"size":artifact.len(),"sha256":sha},
            "signature":"ab".repeat(64)},"artifact_base64":STANDARD.encode(artifact)})
    }

    fn validate_json(value: &Value) -> Result<(), &'static str> {
        validate(&serde_json::to_vec(value).unwrap())
    }

    fn static_elf(size: usize) -> Vec<u8> {
        let mut bytes = vec![0; size];
        bytes[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
        bytes[16..18].copy_from_slice(&2u16.to_le_bytes());
        bytes[18..20].copy_from_slice(&62u16.to_le_bytes());
        bytes[20..24].copy_from_slice(&1u32.to_le_bytes());
        bytes[32..40].copy_from_slice(&64u64.to_le_bytes());
        bytes[52..54].copy_from_slice(&64u16.to_le_bytes());
        bytes[54..56].copy_from_slice(&56u16.to_le_bytes());
        bytes[56..58].copy_from_slice(&1u16.to_le_bytes());
        bytes[64..68].copy_from_slice(&1u32.to_le_bytes());
        bytes
    }

    #[test]
    fn inspection_distinguishes_structure_from_explicit_signature_check() {
        use ring::signature::{Ed25519KeyPair, KeyPair};
        let pair = Ed25519KeyPair::from_seed_unchecked(&[42; 32]).unwrap();
        let key: [u8; 32] = pair.public_key().as_ref().try_into().unwrap();
        let mut value = envelope("linux-x86_64-python3", b"fixture only");
        let mut signed: SignedRelease =
            serde_json::from_value(value["signed_release"].clone()).unwrap();
        signed.signature = pair
            .sign(&module_bundle::signing_bytes(&signed.release))
            .as_ref()
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();
        value["signed_release"] = serde_json::to_value(&signed).unwrap();
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("probe.stratummod");
        let bytes = serde_json::to_vec(&value).unwrap();
        std::fs::write(&path, &bytes).unwrap();
        let unchecked = serde_json::to_value(inspect(&path, None).unwrap()).unwrap();
        let verified = serde_json::to_value(inspect(&path, Some(("lab", &key))).unwrap()).unwrap();
        assert_eq!(unchecked["signature_verification"], "not_checked");
        assert_eq!(
            verified["signature_verification"],
            "verified_against_supplied_key"
        );
        assert_eq!(verified["release"], value["signed_release"]["release"]);
        assert_eq!(verified["publisher_policy"], "not_checked");
        assert_eq!(
            verified["artifact_verification"],
            "verified_shape_and_digest"
        );
        assert_eq!(verified["package_size"], bytes.len());
        assert!(verified.get("artifact_base64").is_none());
        assert!(verified.get("signature").is_none());
        assert!(verified.get("public_key").is_none());
        assert_eq!(read(&path).unwrap(), bytes);
        assert!(inspect(&path, Some(("other", &key))).is_err());
        assert!(inspect(&path, Some(("lab", &[0; 32]))).is_err());
        value["signed_release"]["signature"] = json!("ab".repeat(64));
        std::fs::write(&path, serde_json::to_vec(&value).unwrap()).unwrap();
        assert_eq!(
            inspect(&path, None).unwrap().signature_verification,
            "not_checked"
        );
        assert!(inspect(&path, Some(("lab", &key))).is_err());
    }

    #[test]
    fn standard_decoder_canonical_padding_matches_reencoding() {
        const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        for &a in ALPHABET {
            for &b in ALPHABET {
                for tail in [b"==", b"A=", b"AA"] {
                    let input = [a, b, tail[0], tail[1]];
                    if let Ok(decoded) = STANDARD.decode(input) {
                        assert_eq!(STANDARD.encode(decoded).as_bytes(), &input);
                    }
                }
            }
        }
        for input in [
            "Zg", "Zh==", "Zg=", "Zg===", "Zg==\n", "Zg==AA==", "Zm9=", "A===",
        ] {
            assert!(STANDARD.decode(input).is_err(), "{input}");
        }
    }

    #[test]
    fn recovery_optimization_package_borrows_unescaped_base64() {
        let bytes = serde_json::to_vec(&envelope("linux-x86_64-python3", b"f")).unwrap();
        let parsed: PackageEnvelope = serde_json::from_slice(&bytes).unwrap();
        let start = bytes.as_ptr() as usize;
        let encoded = parsed.artifact_base64.as_ptr() as usize;
        assert!(
            encoded >= start && encoded + parsed.artifact_base64.len() <= start + bytes.len(),
            "normal base64 must not allocate a duplicate string"
        );
        assert_eq!(parsed.artifact_base64, "Zg==");

        // Escaped JSON must keep its old semantic acceptance.
        let escaped = std::str::from_utf8(&bytes)
            .unwrap()
            .replace("Zg==", r"\u005ag==");
        assert_eq!(decode(escaped.as_bytes()).unwrap().into_parts().1, b"f");
    }

    #[test]
    fn checked_package_retains_exact_release_and_artifact_for_admission() {
        let original = envelope("linux-x86_64-python3", b"print('probe')\n");
        let bytes = serde_json::to_vec(&original).unwrap();
        let checked = decode(&bytes).unwrap();
        assert_eq!(
            serde_json::to_value(checked.signed_release()).unwrap(),
            original["signed_release"]
        );
        let (release, artifact) = checked.into_parts();
        assert_eq!(
            serde_json::to_value(release).unwrap(),
            original["signed_release"]
        );
        assert_eq!(artifact, b"print('probe')\n");
        // A structurally valid package is not proof of publisher trust.
        // In particular the fixture has a dummy signature; decode never
        // authorizes it or modifies the original bytes.
        assert_eq!(serde_json::to_vec(&original).unwrap(), bytes);
        let mut bad = original;
        bad["artifact_base64"] = json!("dGFtcGVyZWQ=");
        assert!(decode(&serde_json::to_vec(&bad).unwrap()).is_err());
    }

    #[test]
    fn package_limits_match_signed_release_runtime_limits() {
        let python = "linux-x86_64-python3";
        assert!(validate_json(&envelope(python, &vec![b'x'; module_bundle::MAX_SCRIPT])).is_ok());
        assert!(validate_json(&envelope(
            python,
            &vec![b'x'; module_bundle::MAX_SCRIPT + 1]
        ))
        .is_err());
        let native = "linux-x86_64-static";
        assert!(validate_json(&envelope(native, &static_elf(MAX_ARTIFACT))).is_ok());
        assert!(validate_json(&envelope(native, &static_elf(MAX_ARTIFACT + 1))).is_err());
        let mut bytes = serde_json::to_vec(&envelope(python, b"f")).unwrap();
        bytes.resize(MAX_PACKAGE + 1, b' ');
        assert!(validate(&bytes).is_err());
    }

    #[test]
    fn package_encoding_and_path_are_strict_and_exact() {
        let original = envelope("linux-x86_64-python3", b"f");
        let bytes = serde_json::to_vec(&original).unwrap();
        assert!(validate(&bytes).is_ok());
        let mut wrong = original.clone();
        wrong["artifact_base64"] = json!("Zh=="); // nonzero unused bits
        assert!(validate_json(&wrong).is_err());
        wrong = original.clone();
        wrong["artifact_base64"] = json!("Zg");
        assert!(validate_json(&wrong).is_err());
        wrong = original.clone();
        wrong["signed_release"]["release"]["title"] = json!("unsigned extension");
        assert!(validate_json(&wrong).is_err());
        let duplicated = format!(
            "{{\"artifact_base64\":\"Zg==\",{}",
            std::str::from_utf8(&bytes[1..]).unwrap()
        );
        assert!(validate(duplicated.as_bytes()).is_err());
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("example.stratummod");
        std::fs::write(&file, &bytes).unwrap();
        assert_eq!(read(&file).unwrap(), bytes);
        let link = dir.path().join("link.stratummod");
        std::os::unix::fs::symlink(&file, &link).unwrap();
        assert!(read(&link).is_err());
        let parent = dir.path().join("parent");
        std::os::unix::fs::symlink(dir.path(), &parent).unwrap();
        assert!(read(&parent.join("example.stratummod")).is_err());
        assert!(read(&dir.path().join("example.zip")).is_err());
    }
}
