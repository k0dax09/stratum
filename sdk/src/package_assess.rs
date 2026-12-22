//! Local read-only RPM assessment contract. The host owns package truth.
use serde::{Deserialize, Serialize};
use std::io::{self, Read, Write};

pub const SCHEMA: &str = "package_assess";

#[derive(Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Request {
    package: String,
    desired_version: String,
    observation: Observation,
}

#[derive(Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(
    tag = "state",
    content = "version",
    rename_all = "snake_case",
    deny_unknown_fields
)]
pub enum Observation {
    Installed(String),
    Missing,
    QueryError,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Verdict {
    Match,
    Mismatch,
    Missing,
    QueryError,
}

fn package_name(value: &str) -> bool {
    value.len() <= 128
        && value
            .as_bytes()
            .first()
            .is_some_and(u8::is_ascii_alphanumeric)
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"@._+-".contains(&b))
}

fn exact_version(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b":._+~-^".contains(&b))
}

impl Request {
    pub fn new(package: &str, desired_version: &str, observation: Observation) -> io::Result<Self> {
        let request = Self {
            package: package.into(),
            desired_version: desired_version.into(),
            observation,
        };
        request.validate()?;
        Ok(request)
    }
    fn validate(&self) -> io::Result<()> {
        if !package_name(&self.package)
            || !exact_version(&self.desired_version)
            || matches!(&self.observation, Observation::Installed(v) if !exact_version(v))
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid package assessment fields",
            ));
        }
        Ok(())
    }
    pub fn verdict(&self) -> Verdict {
        match &self.observation {
            Observation::Installed(v) if v == &self.desired_version => Verdict::Match,
            Observation::Installed(_) => Verdict::Mismatch,
            Observation::Missing => Verdict::Missing,
            Observation::QueryError => Verdict::QueryError,
        }
    }
    pub fn read(input: impl Read) -> io::Result<Self> {
        let request: Self = super::decode(input)?;
        request.validate()?;
        Ok(request)
    }
    pub fn write(&self, output: impl Write) -> io::Result<()> {
        super::encode(output, self)
    }
}

impl Verdict {
    pub fn read(input: impl Read) -> io::Result<Self> {
        super::decode(input)
    }
    pub fn write(&self, output: impl Write) -> io::Result<()> {
        super::encode(output, self)
    }
}
