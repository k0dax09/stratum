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

/// Strict canonical lowercase hexadecimal. Validate and decode in one pass.
pub(crate) fn decode_hex<const N: usize>(raw: &str) -> Option<[u8; N]> {
    if raw.len() != N.checked_mul(2)? {
        return None;
    }
    fn nibble(byte: u8) -> Option<u8> {
        match byte {
            b'0'..=b'9' => Some(byte - b'0'),
            b'a'..=b'f' => Some(byte - b'a' + 10),
            _ => None,
        }
    }
    let mut bytes = [0; N];
    for (out, pair) in bytes.iter_mut().zip(raw.as_bytes().as_chunks::<2>().0) {
        *out = (nibble(pair[0])? << 4) | nibble(pair[1])?;
    }
    Some(bytes)
}

/// Format a digest/credential in canonical lowercase hex, with one allocation.
pub(crate) fn encode_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len().saturating_mul(2));
    for &byte in bytes {
        out.push(char::from(HEX[(byte >> 4) as usize]));
        out.push(char::from(HEX[(byte & 15) as usize]));
    }
    out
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
    Ok(encode_hex(digest.finish().as_ref()))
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

fn u16_at(b: &[u8], n: usize) -> Option<u16> {
    Some(u16::from_le_bytes(b.get(n..n + 2)?.try_into().ok()?))
}
fn u32_at(b: &[u8], n: usize) -> Option<u32> {
    Some(u32::from_le_bytes(b.get(n..n + 4)?.try_into().ok()?))
}
fn u64_at(b: &[u8], n: usize) -> Option<u64> {
    Some(u64::from_le_bytes(b.get(n..n + 8)?.try_into().ok()?))
}

fn static_elf_program_table(header: &[u8]) -> Option<std::ops::Range<usize>> {
    if header.get(..7)? != b"\x7fELF\x02\x01\x01"
        || !matches!(u16_at(header, 16)?, 2 | 3)
        || u16_at(header, 18)? != 62
        || u32_at(header, 20)? != 1
        || u16_at(header, 52)? != 64
        || u16_at(header, 54)? != 56
    {
        return None;
    }
    let offset = usize::try_from(u64_at(header, 32)?).ok()?;
    let count = usize::from(u16_at(header, 56)?);
    if offset < 64 || !(1..=1024).contains(&count) {
        return None;
    }
    let end = offset.checked_add(count.checked_mul(56)?)?;
    Some(offset..end)
}

fn static_elf_segments(table: &[u8], size: usize) -> Option<()> {
    let mut load = false;
    for entry in table.as_chunks::<56>().0 {
        match u32_at(entry, 0)? {
            // PT_INTERP requests a dynamic loader, which this sandbox does not provide.
            3 => return None,
            1 => {
                let offset = usize::try_from(u64_at(entry, 8)?).ok()?;
                let filesz = usize::try_from(u64_at(entry, 32)?).ok()?;
                if u64_at(entry, 32)? > u64_at(entry, 40)? || offset.checked_add(filesz)? > size {
                    return None;
                }
                load = true;
            }
            _ => {}
        }
    }
    load.then_some(())
}

fn static_x86_64_elf(bytes: &[u8]) -> Option<()> {
    let table = bytes.get(static_elf_program_table(bytes)?)?;
    static_elf_segments(table, bytes.len())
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

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum ArtifactStreamError {
    Read,
    Oversized,
    Verification(&'static str),
}
impl From<&'static str> for ArtifactStreamError {
    fn from(reason: &'static str) -> Self {
        Self::Verification(reason)
    }
}

/// Verify a static module artifact without retaining its executable bytes.
/// Hash and capture the ELF header/table from the same forward-only bounded
/// stream. The table has at most 1024 entries of 56 bytes each; no seeking or
/// second read can substitute different structural bytes after hashing.
pub(crate) fn verify_static_bundle_reader(
    signed: &SignedRelease,
    publisher: &str,
    key: &[u8; 32],
    reader: impl std::io::Read,
) -> Result<(), ArtifactStreamError> {
    use std::io::{ErrorKind, Read};
    verify_release(signed, publisher, key)?;
    if RuntimeKind::from_platform(&signed.release.platform) != Some(RuntimeKind::Static) {
        return Err("unsupported module runtime".into());
    }
    let expected_size = signed.release.size as usize;
    let expected_digest =
        decode_hex::<32>(&signed.release.sha256).ok_or("invalid module digest")?;
    let mut digest = ring::digest::Context::new(&ring::digest::SHA256);
    let mut stream = reader.take((MAX_ARTIFACT + 1) as u64);
    let mut buffer = [0; 64 * 1024];
    let mut header = [0; 64];
    let mut layout: Option<std::ops::Range<usize>> = None;
    let mut table = Vec::new();
    let mut total = 0usize;
    loop {
        let n = match stream.read(&mut buffer) {
            Ok(0) => break,
            Ok(n) => n,
            Err(error) if error.kind() == ErrorKind::Interrupted => continue,
            Err(_) => return Err(ArtifactStreamError::Read),
        };
        let start = total;
        total += n;
        if total > MAX_ARTIFACT {
            return Err(ArtifactStreamError::Oversized);
        }
        digest.update(&buffer[..n]);
        if start < header.len() {
            let header_end = total.min(header.len());
            header[start..header_end].copy_from_slice(&buffer[..header_end - start]);
            if total >= header.len() {
                layout =
                    static_elf_program_table(&header).filter(|range| range.end <= expected_size);
                if let Some(range) = &layout {
                    table.reserve_exact(range.len());
                }
            }
        }
        if let Some(range) = &layout {
            let from = range.start.max(start);
            let to = range.end.min(total);
            if from < to {
                table.extend_from_slice(&buffer[from - start..to - start]);
            }
        }
    }
    if total != expected_size {
        return Err("module artifact size mismatch".into());
    }
    if digest.finish().as_ref() != expected_digest {
        return Err("module artifact digest mismatch".into());
    }
    let range = layout.ok_or("unsupported native module artifact")?;
    if table.len() != range.len() {
        return Err("unsupported native module artifact".into());
    }
    static_elf_segments(&table, total).ok_or_else(|| "unsupported native module artifact".into())
}

#[cfg(test)]
mod streaming_tests {
    use super::*;
    use ring::signature::{Ed25519KeyPair, KeyPair};
    use std::io::{self, Read};

    fn elf(size: usize, offset: usize, count: u16) -> Vec<u8> {
        let mut bytes = vec![0; size];
        bytes[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
        bytes[16..18].copy_from_slice(&2u16.to_le_bytes());
        bytes[18..20].copy_from_slice(&62u16.to_le_bytes());
        bytes[20..24].copy_from_slice(&1u32.to_le_bytes());
        bytes[32..40].copy_from_slice(&(offset as u64).to_le_bytes());
        bytes[52..54].copy_from_slice(&64u16.to_le_bytes());
        bytes[54..56].copy_from_slice(&56u16.to_le_bytes());
        bytes[56..58].copy_from_slice(&count.to_le_bytes());
        if offset.checked_add(56).is_some_and(|end| end <= size) {
            bytes[offset..offset + 4].copy_from_slice(&1u32.to_le_bytes());
            bytes[offset + 32..offset + 40].copy_from_slice(&(size as u64).to_le_bytes());
            bytes[offset + 40..offset + 48].copy_from_slice(&(size as u64).to_le_bytes());
        }
        bytes
    }
    fn sign(bytes: &[u8]) -> (SignedRelease, [u8; 32]) {
        let key = Ed25519KeyPair::from_seed_unchecked(&[7; 32]).unwrap();
        let release = Release {
            id: "probe".into(),
            version: "1.0".into(),
            protocol: 1,
            schema: "ping".into(),
            platform: RuntimeKind::Static.platform().into(),
            publisher: "lab".into(),
            author: "Lab".into(),
            license: "Apache-2.0".into(),
            permissions: vec![],
            size: bytes.len() as u64,
            sha256: ring::digest::digest(&ring::digest::SHA256, bytes)
                .as_ref()
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect(),
        };
        let signature = key
            .sign(&signing_bytes(&release))
            .as_ref()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        (
            SignedRelease { release, signature },
            key.public_key().as_ref().try_into().unwrap(),
        )
    }
    struct BoundedReader<'a> {
        bytes: &'a [u8],
        chunk: usize,
    }
    impl Read for BoundedReader<'_> {
        fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
            if buffer.len() > 64 * 1024 {
                return Err(io::Error::other("oversized read buffer"));
            }
            let n = buffer.len().min(self.bytes.len()).min(self.chunk);
            buffer[..n].copy_from_slice(&self.bytes[..n]);
            self.bytes = &self.bytes[n..];
            Ok(n)
        }
    }
    #[test]
    fn maximum_native_artifact_verifies_with_bounded_reads() {
        // Program table straddles the read buffer boundary, far from ELF header.
        let bytes = elf(MAX_ARTIFACT, 64 * 1024 - 11, 1024);
        let (signed, key) = sign(&bytes);
        assert_eq!(verify_bundle(&signed, "lab", &key, &bytes), Ok(()));
        assert_eq!(
            verify_static_bundle_reader(
                &signed,
                "lab",
                &key,
                BoundedReader {
                    bytes: &bytes,
                    chunk: usize::MAX
                }
            ),
            Ok(())
        );
        let mut grew = bytes.clone();
        grew.push(0);
        assert_eq!(
            verify_static_bundle_reader(&signed, "lab", &key, grew.as_slice()),
            Err(ArtifactStreamError::Oversized)
        );
        let mut interpreter = bytes;
        let last = 64 * 1024 - 11 + 1023 * 56;
        interpreter[last..last + 4].copy_from_slice(&3u32.to_le_bytes());
        let (signed, key) = sign(&interpreter);
        assert_eq!(
            verify_bundle(&signed, "lab", &key, &interpreter),
            Err("unsupported native module artifact")
        );
        assert_eq!(
            verify_static_bundle_reader(&signed, "lab", &key, interpreter.as_slice()),
            Err(ArtifactStreamError::Verification(
                "unsupported native module artifact"
            ))
        );
    }
    #[test]
    fn streaming_native_verifier_preserves_shape_and_digest_failures() {
        let valid = elf(4096, 129, 2);
        let mut cases = vec![valid.clone()];
        for (offset, replacement) in [
            (0, vec![0]),
            (129, 3u32.to_le_bytes().to_vec()),
            (56, 0u16.to_le_bytes().to_vec()),
            (32, u64::MAX.to_le_bytes().to_vec()),
            (129 + 32, u64::MAX.to_le_bytes().to_vec()),
            (129 + 8, u64::MAX.to_le_bytes().to_vec()),
        ] {
            let mut bytes = valid.clone();
            bytes[offset..offset + replacement.len()].copy_from_slice(&replacement);
            cases.push(bytes);
        }
        let truncated = elf(128, 64, 2);
        cases.push(truncated);
        for bytes in cases {
            let (signed, key) = sign(&bytes);
            assert_eq!(
                verify_static_bundle_reader(
                    &signed,
                    "lab",
                    &key,
                    BoundedReader {
                        bytes: &bytes,
                        chunk: 7
                    }
                ),
                verify_bundle(&signed, "lab", &key, &bytes)
                    .map_err(ArtifactStreamError::Verification)
            );
        }
        let (signed, key) = sign(&valid);
        let mut altered = valid.clone();
        altered[4000] ^= 1;
        assert_eq!(
            verify_static_bundle_reader(&signed, "lab", &key, altered.as_slice()),
            Err(ArtifactStreamError::Verification(
                "module artifact digest mismatch"
            ))
        );
        assert_eq!(
            verify_static_bundle_reader(&signed, "lab", &key, &valid[..valid.len() - 1]),
            Err(ArtifactStreamError::Verification(
                "module artifact size mismatch"
            ))
        );
        assert_eq!(
            verify_static_bundle_reader(&signed, "wrong", &key, valid.as_slice()),
            Err(ArtifactStreamError::Verification(
                "unsupported module release"
            ))
        );
    }
}

#[cfg(test)]
mod canonical_hex_tests {
    use super::*;

    #[test]
    fn roundtrip_all_byte_values_and_preserve_strict_lowercase_wire_format() {
        let bytes: [u8; 256] = std::array::from_fn(|i| i as u8);
        let canonical: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(encode_hex(&bytes), canonical);
        assert_eq!(decode_hex::<256>(&canonical), Some(bytes));
        assert_eq!(decode_hex::<0>(""), Some([]));
        assert_eq!(encode_hex(&[]), "");
        for a in 0u8..=255 {
            for b in 0u8..=255 {
                let pair = [a, b];
                if let Ok(text) = std::str::from_utf8(&pair) {
                    let expected = if pair
                        .iter()
                        .all(|c| c.is_ascii_digit() || matches!(c, b'a'..=b'f'))
                    {
                        Some([u8::from_str_radix(text, 16).unwrap()])
                    } else {
                        None
                    };
                    assert_eq!(decode_hex::<1>(text), expected, "{pair:?}");
                }
            }
        }
        for malformed in ["1", "000", "0X", "+1", "-1", "é", "💡", "AA"] {
            assert_eq!(decode_hex::<1>(malformed), None);
        }
    }
}
