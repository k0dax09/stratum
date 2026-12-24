//! Signed module release format. The verifier does not execute artifacts.
use serde::{Deserialize, Serialize};

pub(crate) const MAX_ARTIFACT: usize = 8 * 1024 * 1024;
pub(crate) const MAX_SCRIPT: usize = 1024 * 1024;
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum RuntimeKind {
    Static,
    Python3,
    Bash,
    Lua54,
}
impl RuntimeKind {
    pub(crate) fn from_platform(platform: &str) -> Option<Self> {
        match platform {
            "linux-x86_64-static" => Some(Self::Static),
            "linux-x86_64-python3" => Some(Self::Python3),
            "linux-x86_64-bash" => Some(Self::Bash),
            "linux-x86_64-lua54" => Some(Self::Lua54),
            _ => None,
        }
    }
    pub(crate) fn platform(self) -> &'static str {
        match self {
            Self::Static => "linux-x86_64-static",
            Self::Python3 => "linux-x86_64-python3",
            Self::Bash => "linux-x86_64-bash",
            Self::Lua54 => "linux-x86_64-lua54",
        }
    }
    pub(crate) fn profile(self) -> &'static str {
        match self {
            Self::Static => "static",
            Self::Python3 => "python3",
            Self::Bash => "bash",
            Self::Lua54 => "lua54",
        }
    }
    fn size_ok(self, size: u64) -> bool {
        match self {
            Self::Static => (64..=MAX_ARTIFACT as u64).contains(&size),
            _ => (1..=MAX_SCRIPT as u64).contains(&size),
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Release {
    pub(crate) id: String,
    pub(crate) version: String,
    pub(crate) protocol: u32,
    pub(crate) schema: String,
    pub(crate) platform: String,
    pub(crate) publisher: String,
    pub(crate) author: String,
    pub(crate) license: String,
    pub(crate) permissions: Vec<String>,
    pub(crate) size: u64,
    pub(crate) sha256: String,
}

impl Release {
    pub(crate) fn requires_service_report(&self) -> bool {
        self.permissions
            .iter()
            .any(|permission| permission == "service.read")
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct SignedRelease {
    pub(crate) release: Release,
    pub(crate) signature: String,
}

pub(crate) fn decode_hex<const N: usize>(raw: &str) -> Option<[u8; N]> {
    if raw.len() != N * 2
        || !raw
            .bytes()
            .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
    {
        return None;
    }
    let mut bytes = [0; N];
    for (i, value) in bytes.iter_mut().enumerate() {
        *value = u8::from_str_radix(&raw[i * 2..i * 2 + 2], 16).ok()?;
    }
    Some(bytes)
}

pub(crate) fn signing_bytes(release: &Release) -> Vec<u8> {
    let mut bytes = b"STRATUM-MODULE-RELEASE-V1\0".to_vec();
    bytes.extend(serde_json::to_vec(release).expect("serializable release"));
    bytes
}

/// Exact, domain-separated fingerprint for pinning a previously accepted
/// signed release. The canonical metadata includes all permissions, schema,
/// publisher, identity and artifact digest; the raw Ed25519 signature is also
/// bound. A key rotation never relies on the artifact hash alone.
pub(crate) fn signed_fingerprint(signed: &SignedRelease) -> Result<String, &'static str> {
    if !valid_signed_shape(signed) {
        return Err("invalid signed release shape");
    }
    let bytes = signing_bytes(&signed.release);
    let signature = decode_hex::<64>(&signed.signature).ok_or("invalid module signature")?;
    let mut digest = ring::digest::Context::new(&ring::digest::SHA256);
    digest.update(b"STRATUM-MODULE-RETIRED-PIN-V1\0");
    digest.update(&(bytes.len() as u64).to_be_bytes());
    digest.update(&bytes);
    digest.update(&signature);
    Ok(digest
        .finish()
        .as_ref()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect())
}

pub(crate) fn valid_id(id: &str) -> bool {
    (1..=64).contains(&id.len())
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
}

pub(crate) fn valid_version(version: &str) -> bool {
    let bytes = version.as_bytes();
    (1..=64).contains(&bytes.len())
        && bytes.first().is_some_and(u8::is_ascii_alphanumeric)
        && bytes.last().is_some_and(u8::is_ascii_alphanumeric)
        && !version.contains("..")
        && bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || b".-_+".contains(b))
}

pub(crate) fn valid_author(author: &str) -> bool {
    (1..=128).contains(&author.len())
        && author.trim() == author
        && !author.chars().any(char::is_control)
}

pub(crate) const READ_CAPABILITIES: [&str; 4] = [
    "inventory.read",
    "os_release.read",
    "package.read",
    "service.read",
];
pub(crate) fn valid_permissions(schema: &str, permissions: &[String]) -> bool {
    if schema != stratum_module_sdk::read_report::SCHEMA {
        return permissions.is_empty();
    }
    (1..=READ_CAPABILITIES.len()).contains(&permissions.len())
        && permissions.windows(2).all(|p| p[0] < p[1])
        && permissions
            .iter()
            .all(|p| READ_CAPABILITIES.contains(&p.as_str()))
}
pub(crate) fn valid_signed_shape(signed: &SignedRelease) -> bool {
    let r = &signed.release;
    valid_id(&r.id)
        && !matches!(r.id.as_str(), "os_release" | "os-release")
        && valid_version(&r.version)
        && r.protocol == 1
        && matches!(r.schema.as_str(), "ping" | "package_assess" | "read_report")
        && RuntimeKind::from_platform(&r.platform).is_some_and(|kind| {
            matches!(kind, RuntimeKind::Static | RuntimeKind::Python3) && kind.size_ok(r.size)
        })
        && valid_id(&r.publisher)
        && valid_author(&r.author)
        && valid_version(&r.license)
        && valid_permissions(&r.schema, &r.permissions)
        && decode_hex::<32>(&r.sha256).is_some_and(|value| value != [0; 32])
        && decode_hex::<64>(&signed.signature).is_some()
}

pub(crate) fn verify_release(
    signed: &SignedRelease,
    publisher: &str,
    key: &[u8; 32],
) -> Result<(), &'static str> {
    if !valid_signed_shape(signed) || signed.release.publisher != publisher || key == &[0; 32] {
        return Err("unsupported module release");
    }
    let signature = decode_hex::<64>(&signed.signature).ok_or("invalid module signature")?;
    ring::signature::UnparsedPublicKey::new(&ring::signature::ED25519, key)
        .verify(&signing_bytes(&signed.release), &signature)
        .map_err(|_| "invalid module signature")
}

fn static_x86_64_elf(bytes: &[u8]) -> Option<()> {
    fn u16_at(b: &[u8], n: usize) -> Option<u16> {
        Some(u16::from_le_bytes(b.get(n..n + 2)?.try_into().ok()?))
    }
    fn u32_at(b: &[u8], n: usize) -> Option<u32> {
        Some(u32::from_le_bytes(b.get(n..n + 4)?.try_into().ok()?))
    }
    fn u64_at(b: &[u8], n: usize) -> Option<u64> {
        Some(u64::from_le_bytes(b.get(n..n + 8)?.try_into().ok()?))
    }
    if bytes.get(..7)? != b"\x7fELF\x02\x01\x01"
        || !matches!(u16_at(bytes, 16)?, 2 | 3)
        || u16_at(bytes, 18)? != 62
        || u32_at(bytes, 20)? != 1
        || u16_at(bytes, 52)? != 64
        || u16_at(bytes, 54)? != 56
    {
        return None;
    }
    let offset = usize::try_from(u64_at(bytes, 32)?).ok()?;
    let count = usize::from(u16_at(bytes, 56)?);
    if offset < 64 || !(1..=1024).contains(&count) {
        return None;
    }
    let end = offset.checked_add(count.checked_mul(56)?)?;
    let table = bytes.get(offset..end)?;
    let mut load = false;
    for entry in table.as_chunks::<56>().0 {
        match u32_at(entry, 0)? {
            // PT_INTERP requests a dynamic loader, which this sandbox does not provide.
            3 => return None,
            1 => {
                let offset = usize::try_from(u64_at(entry, 8)?).ok()?;
                let filesz = usize::try_from(u64_at(entry, 32)?).ok()?;
                if u64_at(entry, 32)? > u64_at(entry, 40)? {
                    return None;
                }
                bytes.get(offset..offset.checked_add(filesz)?)?;
                load = true;
            }
            _ => {}
        }
    }
    load.then_some(())
}

pub(crate) fn verify_bundle(
    signed: &SignedRelease,
    publisher: &str,
    key: &[u8; 32],
    artifact: &[u8],
) -> Result<(), &'static str> {
    verify_release(signed, publisher, key)?;
    verify_artifact(signed, artifact)
}

/// Validate the artifact bound by the release independently of publisher trust.
/// Local package transport preflights bytes; the server still verifies the signature.
pub(crate) fn verify_artifact(signed: &SignedRelease, artifact: &[u8]) -> Result<(), &'static str> {
    if !valid_signed_shape(signed) {
        return Err("unsupported module release");
    }
    if artifact.len() > MAX_ARTIFACT || artifact.len() as u64 != signed.release.size {
        return Err("module artifact size mismatch");
    }
    let expected = decode_hex::<32>(&signed.release.sha256).ok_or("invalid module digest")?;
    if ring::digest::digest(&ring::digest::SHA256, artifact).as_ref() != expected {
        return Err("module artifact digest mismatch");
    }
    match RuntimeKind::from_platform(&signed.release.platform)
        .ok_or("unsupported module runtime")?
    {
        RuntimeKind::Static => {
            static_x86_64_elf(artifact).ok_or("unsupported native module artifact")
        }
        _ if !artifact.is_empty()
            && artifact.len() <= MAX_SCRIPT
            && !artifact.contains(&0)
            && std::str::from_utf8(artifact).is_ok() =>
        {
            Ok(())
        }
        _ => Err("invalid UTF-8 script artifact"),
    }
}
