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

#[derive(Debug, PartialEq, Eq)]
pub struct UpdateRequest { pub name: String, pub from: String, pub to: String, pub snapshot: String }
#[derive(Debug, PartialEq, Eq)]
pub struct UpdatePermit { pub name: String, pub from: String, pub target: Approved, pub snapshot: String, pub base_digest: String }
#[derive(Debug, PartialEq, Eq)]
pub enum UpdateDecision { Apply, Already }

pub fn parse_update_request(frame: &[u8]) -> Result<UpdateRequest, &'static str> {
    if frame.is_empty() || frame.len()>MAX_FRAME || !frame.ends_with(b"\n") {return Err("invalid_frame");}
    let line=std::str::from_utf8(&frame[..frame.len()-1]).map_err(|_|"invalid_frame")?;
    let fields:Vec<_>=line.split('\t').collect();
    let ["update-exact",name,from,to,snapshot]=fields.as_slice() else {return Err("invalid_request");};
    if !name_ok(name)||!version_ok(from)||!version_ok(to)||from==to||!hex(snapshot,32) {return Err("invalid_request");}
    Ok(UpdateRequest{name:(*name).into(),from:(*from).into(),to:(*to).into(),snapshot:snapshot.to_ascii_lowercase()})
}
pub fn parse_update_permit(bytes:&[u8])->Result<UpdatePermit,&'static str> {
    if bytes.is_empty()||bytes.len()>MAX_POLICY||!bytes.ends_with(b"\n") {return Err("invalid_policy");}
    let line=std::str::from_utf8(&bytes[..bytes.len()-1]).map_err(|_|"invalid_policy")?;
    let fields:Vec<_>=line.split('\t').collect();
    let [name,from,to,artifact,digest,fingerprint,snapshot,base]=fields.as_slice() else {return Err("invalid_policy");};
    if !name_ok(name)||!version_ok(from)||!version_ok(to)||from==to||!artifact_ok(artifact)||!hex(digest,64)||!hex(fingerprint,40)||!hex(snapshot,32)||!hex(base,64) {return Err("invalid_policy");}
    Ok(UpdatePermit{name:(*name).into(),from:(*from).into(),target:Approved{version:(*to).into(),artifact:(*artifact).into(),digest:digest.to_ascii_lowercase(),fingerprint:fingerprint.to_ascii_uppercase()},snapshot:snapshot.to_ascii_lowercase(),base_digest:base.to_ascii_lowercase()})
}
pub fn authorize_update<'a>(permit:&'a UpdatePermit, request:&UpdateRequest, receipt:Option<&[u8]>) -> Result<&'a Approved,&'static str> {
    if permit.name!=request.name||permit.from!=request.from||permit.target.version!=request.to||permit.snapshot!=request.snapshot {return Err("not_approved");}
    let receipt=receipt.ok_or("snapshot_required")?;
    // A local provider receipt supplied by the (trusted) test harness. Not a hypervisor attestation.
    let expected=format!("{}\t{}\n",permit.snapshot,permit.base_digest);
    if receipt!=expected.as_bytes(){return Err("snapshot_mismatch");}
    Ok(&permit.target)
}
pub fn update_current(request:&UpdateRequest,current:Option<&str>)->Result<UpdateDecision,&'static str>{
    if current==Some(request.to.as_str()){Ok(UpdateDecision::Already)}
    else if current==Some(request.from.as_str()){Ok(UpdateDecision::Apply)}
    else{Err("source_version_mismatch")}
}

pub mod btrfs_evidence;
