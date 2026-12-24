//! A bounded, read-only report contract. The host supplies observations;
//! modules compute a report without obtaining a handle to host resources.
use serde::{Deserialize, Deserializer, Serialize};
use std::{
    collections::BTreeSet,
    io::{self, Read, Write},
};
pub const SCHEMA: &str = "read_report";
pub const REQUEST_LIMIT: usize = 4096;
pub const RESPONSE_LIMIT: usize = 512;
pub const MAX_PACKAGES: usize = 4;
pub const MAX_SERVICES: usize = 4;
pub const MAX_METRICS: usize = 8;
fn invalid() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "invalid read-report contract")
}
fn read<T: serde::de::DeserializeOwned>(r: impl Read, limit: usize) -> io::Result<T> {
    let mut bytes = Vec::new();
    r.take((limit + 1) as u64).read_to_end(&mut bytes)?;
    if bytes.len() > limit {
        return Err(invalid());
    }
    serde_json::from_slice(&bytes).map_err(|_| invalid())
}
fn write(w: impl Write, v: &impl Serialize, limit: usize) -> io::Result<()> {
    let mut w = w;
    let mut bytes = serde_json::to_vec(v)?;
    bytes.push(b'\n');
    if bytes.len() > limit {
        return Err(invalid());
    }
    w.write_all(&bytes)?;
    w.flush()
}
fn id_valid(id: &str) -> bool {
    (1..=64).contains(&id.len())
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_-".contains(&b))
        && !matches!(id, "os-release" | "os_release")
}
fn token(s: &str, max: usize) -> bool {
    (1..=max).contains(&s.len())
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
}
fn version(s: &str) -> bool {
    (1..=128).contains(&s.len())
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b":._+~^-".contains(&b))
}
fn present<'de, D, T>(d: D) -> Result<Option<T>, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    Option::<T>::deserialize(d)
}
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Inventory {
    pub architecture: String,
    pub logical_cpus: u32,
    pub ram_bytes: u64,
    pub root_total_bytes: u64,
    pub root_available_bytes: u64,
}
impl Inventory {
    fn valid(&self) -> bool {
        token(&self.architecture, 32)
            && (1..=4096).contains(&self.logical_cpus)
            && self.ram_bytes > 0
            && self.root_total_bytes > 0
            && self.root_available_bytes <= self.root_total_bytes
    }
}
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OsRelease {
    pub id: String,
    #[serde(deserialize_with = "present")]
    pub version_id: Option<String>,
}
impl OsRelease {
    fn valid(&self) -> bool {
        token(&self.id, 64) && self.version_id.as_deref().is_none_or(version)
    }
}
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PackageState {
    Installed,
    Missing,
    QueryError,
}
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Package {
    pub name: String,
    pub state: PackageState,
    #[serde(deserialize_with = "present")]
    pub version: Option<String>,
}
impl Package {
    fn valid(&self) -> bool {
        package_name(&self.name)
            && match self.state {
                PackageState::Installed => self.version.as_deref().is_some_and(version),
                PackageState::Missing | PackageState::QueryError => self.version.is_none(),
            }
    }
}
pub fn package_name(s: &str) -> bool {
    (1..=128).contains(&s.len())
        && s.as_bytes()[0].is_ascii_alphanumeric()
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"@._+-".contains(&b))
}
/// Explicit read-only system service observation. No command, arguments or
/// transport details are supplied to modules.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ServiceState {
    Active,
    Inactive,
    Failed,
    Missing,
    Unknown,
    QueryError,
}
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Service {
    pub name: String,
    pub state: ServiceState,
}
pub fn service_name(name: &str) -> bool {
    (9..=128).contains(&name.len())
        && name.as_bytes()[0].is_ascii_alphanumeric()
        && name.ends_with(".service")
        && !name.contains("..")
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_.@-".contains(&b))
}
fn present_services<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<Service>, D::Error> {
    let values = Vec::<Service>::deserialize(d)?;
    if values.is_empty() {
        return Err(serde::de::Error::custom(
            "present services must not be empty",
        ));
    }
    Ok(values)
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Request {
    pub id: String,
    protocol: u32,
    schema: String,
    #[serde(deserialize_with = "present")]
    pub inventory: Option<Inventory>,
    #[serde(deserialize_with = "present")]
    pub os_release: Option<OsRelease>,
    pub packages: Vec<Package>,
    // Omit when no service observation was requested, preserving v1 wire
    // compatibility for existing modules.
    #[serde(
        default,
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "present_services"
    )]
    pub services: Vec<Service>,
}
impl Request {
    pub fn new(
        id: &str,
        inventory: Option<Inventory>,
        os_release: Option<OsRelease>,
        packages: Vec<Package>,
    ) -> io::Result<Self> {
        Self::new_with_services(id, inventory, os_release, packages, Vec::new())
    }
    pub fn new_with_services(
        id: &str,
        inventory: Option<Inventory>,
        os_release: Option<OsRelease>,
        packages: Vec<Package>,
        services: Vec<Service>,
    ) -> io::Result<Self> {
        let request = Self {
            id: id.into(),
            protocol: 1,
            schema: SCHEMA.into(),
            inventory,
            os_release,
            packages,
            services,
        };
        if !request.valid(id) {
            return Err(invalid());
        }
        Ok(request)
    }
    fn valid(&self, id: &str) -> bool {
        id_valid(id)
            && self.id == id
            && self.protocol == 1
            && self.schema == SCHEMA
            && (self.inventory.is_some()
                || self.os_release.is_some()
                || !self.packages.is_empty()
                || !self.services.is_empty())
            && self.inventory.as_ref().is_none_or(Inventory::valid)
            && self.os_release.as_ref().is_none_or(OsRelease::valid)
            && self.packages.len() <= MAX_PACKAGES
            && self.packages.iter().all(Package::valid)
            && self
                .packages
                .iter()
                .map(|p| &p.name)
                .collect::<BTreeSet<_>>()
                .len()
                == self.packages.len()
            && self.services.len() <= MAX_SERVICES
            && self.services.iter().all(|s| service_name(&s.name))
            && self
                .services
                .iter()
                .map(|s| &s.name)
                .collect::<BTreeSet<_>>()
                .len()
                == self.services.len()
    }
    pub fn read(r: impl Read, id: &str) -> io::Result<Self> {
        let request: Self = read(r, REQUEST_LIMIT)?;
        if !request.valid(id) {
            return Err(invalid());
        }
        Ok(request)
    }
    pub fn write(&self, w: impl Write) -> io::Result<()> {
        if !self.valid(&self.id) {
            return Err(invalid());
        }
        write(w, self, REQUEST_LIMIT)
    }
}
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Status {
    Ok,
    Warning,
    Critical,
}
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Metric {
    pub name: String,
    pub value: i64,
}
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Label {
    pub name: String,
    pub value: String,
}
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Report {
    pub id: String,
    protocol: u32,
    schema: String,
    pub status: Status,
    pub summary: String,
    pub metrics: Vec<Metric>,
    pub labels: Vec<Label>,
}
fn text(s: &str, max: usize) -> bool {
    (1..=max).contains(&s.len()) && !s.chars().any(char::is_control)
}
impl Report {
    pub fn new(
        id: &str,
        status: Status,
        summary: &str,
        metrics: Vec<Metric>,
        labels: Vec<Label>,
    ) -> io::Result<Self> {
        let response = Self {
            id: id.into(),
            protocol: 1,
            schema: SCHEMA.into(),
            status,
            summary: summary.into(),
            metrics,
            labels,
        };
        if !response.valid(id) {
            return Err(invalid());
        }
        Ok(response)
    }
    fn valid(&self, id: &str) -> bool {
        id_valid(id)
            && self.id == id
            && self.protocol == 1
            && self.schema == SCHEMA
            && text(&self.summary, 128)
            && self.metrics.len() <= MAX_METRICS
            && self.labels.len() <= 4
            && self.metrics.iter().all(|m| token(&m.name, 32))
            && self
                .labels
                .iter()
                .all(|l| token(&l.name, 32) && text(&l.value, 64))
            && self
                .metrics
                .iter()
                .map(|m| &m.name)
                .chain(self.labels.iter().map(|l| &l.name))
                .collect::<BTreeSet<_>>()
                .len()
                == self.metrics.len() + self.labels.len()
    }
    pub fn read(r: impl Read, id: &str) -> io::Result<Self> {
        let response: Self = read(r, RESPONSE_LIMIT)?;
        if !response.valid(id) {
            return Err(invalid());
        }
        Ok(response)
    }
    pub fn write(&self, w: impl Write) -> io::Result<()> {
        if !self.valid(&self.id) {
            return Err(invalid());
        }
        write(w, self, RESPONSE_LIMIT)
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn report_has_strict_fields_and_bounded_unique_metrics() {
        let input=br#"{"id":"report","protocol":1,"schema":"read_report","inventory":null,"os_release":{"id":"altlinux","version_id":null},"packages":[]}"#;
        let r = Request::read(input.as_slice(), "report").unwrap();
        assert_eq!(r.os_release.unwrap().id, "altlinux");
        for invalid_input in [br#"{"id":"report","protocol":1,"schema":"read_report","inventory":null,"os_release":{"id":"altlinux"},"packages":[]}"#.as_slice(),br#"{"id":"report","id":"report","protocol":1,"schema":"read_report","inventory":null,"os_release":{"id":"altlinux","version_id":null},"packages":[]}"#.as_slice(),br#"{"id":"report","protocol":1,"schema":"read_report","inventory":null,"os_release":null,"packages":[]}"#.as_slice()] {assert!(Request::read(invalid_input,"report").is_err());}
        let report = Report::new(
            "report",
            Status::Ok,
            "OK",
            vec![Metric {
                name: "packages".into(),
                value: 2,
            }],
            vec![],
        )
        .unwrap();
        let mut bytes = Vec::new();
        report.write(&mut bytes).unwrap();
        assert_eq!(Report::read(bytes.as_slice(), "report").unwrap(), report);
        assert!(Report::new(
            "report",
            Status::Ok,
            "OK",
            vec![Metric {
                name: "count".into(),
                value: 1
            }],
            vec![Label {
                name: "count".into(),
                value: "x".into()
            }]
        )
        .is_err());
        assert!(Report::read(bytes.as_slice(), "other").is_err());
    }
}
