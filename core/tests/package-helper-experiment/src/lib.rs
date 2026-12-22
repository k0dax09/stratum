//! D3 experiment: deliberately narrow install-exact protocol, not production wiring.
use std::collections::BTreeMap;

pub const MAX_FRAME: usize = 512;
const MAX_POLICY: usize = 8192;
#[derive(Debug, PartialEq, Eq)]
pub struct Request { pub name: String, pub version: String }
#[derive(Debug, PartialEq, Eq)]
pub struct Approved { pub version: String, pub artifact: String, pub digest: String, pub fingerprint: String }
pub type Policy = BTreeMap<String, Approved>;

fn alnum_start(s: &str) -> bool { s.as_bytes().first().is_some_and(u8::is_ascii_alphanumeric) }
fn name_ok(s: &str) -> bool { s.len() <= 128 && alnum_start(s) && s.as_bytes().last().is_some_and(u8::is_ascii_alphanumeric) && s.bytes().all(|b| b.is_ascii_alphanumeric() || b"-_".contains(&b)) }
fn version_ok(s: &str) -> bool { s.len() <= 128 && alnum_start(s) && s.bytes().all(|b| b.is_ascii_alphanumeric() || b"._+-:~".contains(&b)) }
fn artifact_ok(s: &str) -> bool { s.len() <= 255 && alnum_start(s) && s.ends_with(".rpm") && !s.contains("..") && s.bytes().all(|b| b.is_ascii_alphanumeric() || b"._+-~".contains(&b)) }
fn hex(s: &str, n: usize) -> bool { s.len() == n && s.bytes().all(|b| b.is_ascii_hexdigit()) }

pub fn parse_request(frame: &[u8]) -> Result<Request, &'static str> {
    if frame.is_empty() || frame.len() > MAX_FRAME || !frame.ends_with(b"\n") { return Err("invalid_frame"); }
    let line = std::str::from_utf8(&frame[..frame.len()-1]).map_err(|_| "invalid_frame")?;
    let fields: Vec<_> = line.split('\t').collect();
    let ["install-exact", name, version] = fields.as_slice() else { return Err("invalid_request"); };
    if !name_ok(name) || !version_ok(version) { return Err("invalid_request"); }
    Ok(Request {name: (*name).into(), version: (*version).into()})
}
pub fn parse_policy(bytes: &[u8]) -> Result<Policy, &'static str> {
    if bytes.is_empty() || bytes.len() > MAX_POLICY || !bytes.ends_with(b"\n") { return Err("invalid_policy"); }
    let text = std::str::from_utf8(bytes).map_err(|_| "invalid_policy")?;
    let mut map = BTreeMap::new();
    for line in text.strip_suffix('\n').unwrap().split('\n') {
        let fields: Vec<_> = line.split('\t').collect();
        let [name, version, artifact, digest, fingerprint] = fields.as_slice() else { return Err("invalid_policy"); };
        if !name_ok(name) || !version_ok(version) || !artifact_ok(artifact) || !hex(digest,64) || !hex(fingerprint,40) || map.len() >= 32 { return Err("invalid_policy"); }
        let approved = Approved {version: (*version).into(), artifact: (*artifact).into(), digest: digest.to_ascii_lowercase(), fingerprint: fingerprint.to_ascii_uppercase()};
        if map.insert((*name).into(), approved).is_some() { return Err("invalid_policy"); }
    }
    Ok(map)
}

pub fn authorize<'a>(policy: &'a Policy, request: &Request) -> Result<&'a Approved, &'static str> {
    policy.get(&request.name).filter(|p| p.version == request.version).ok_or("not_approved")
}
pub fn check_peer_uid(actual: u32, expected: u32) -> Result<(), &'static str> {
    if expected != 0 && actual == expected { Ok(()) } else { Err("peer_denied") }
}
