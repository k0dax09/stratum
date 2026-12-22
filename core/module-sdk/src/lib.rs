//! JSON over standard input and output for Stratum modules.

pub mod package_assess;
pub mod read_report;
pub mod os_release {
    use std::io::{self, Read, Write};

    use serde::{Deserialize, Serialize};

    pub const MODULE_ID: &str = "os_release";
    pub const PROTOCOL_VERSION: u32 = 1;
    pub const PERMISSION: &str = "os_release.read";
    pub use super::MESSAGE_LIMIT;

    /// OS metadata provided by the agent. Protocol v1 expects these fields back.
    #[derive(Debug, Deserialize, Eq, PartialEq, Serialize)]
    #[serde(deny_unknown_fields)]
    pub struct Observation {
        pub id: String,
        pub version_id: Option<String>,
    }

    /// Reads a complete JSON observation. The agent closes stdin after the message.
    pub fn read_observation(input: impl Read) -> io::Result<Observation> {
        super::decode(input)
    }

    /// Writes one JSON observation and flushes stdout for the agent.
    pub fn write_observation(output: impl Write, observation: &Observation) -> io::Result<()> {
        super::encode(output, observation)
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn round_trip_preserves_unknown_version() {
            let input = br#"{"id":"example","version_id":null}"#;
            let observation = read_observation(&input[..]).unwrap();
            let mut output = Vec::new();
            write_observation(&mut output, &observation).unwrap();
            assert_eq!(output.strip_suffix(b"\n"), Some(input.as_slice()));
        }

        #[test]
        fn rejects_invalid_messages() {
            let input = br#"{"id":"example","extra":true}"#;
            assert!(read_observation(&input[..]).is_err());
            assert!(read_observation(&[b' '; MESSAGE_LIMIT + 1][..]).is_err());
        }
    }
}

use serde::{Deserialize, Serialize};
use std::io::{self, Read, Write};

pub const MESSAGE_LIMIT: usize = 512;
pub const VERSION: u32 = 1;
pub const SCHEMA: &str = "ping";

fn decode<T: serde::de::DeserializeOwned>(input: impl Read) -> io::Result<T> {
    let mut bytes = Vec::new();
    input
        .take((MESSAGE_LIMIT + 1) as u64)
        .read_to_end(&mut bytes)?;
    if bytes.len() > MESSAGE_LIMIT {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "module input exceeds size limit",
        ));
    }
    serde_json::from_slice(&bytes)
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))
}
fn encode(mut output: impl Write, observation: &impl Serialize) -> io::Result<()> {
    let mut bytes = serde_json::to_vec(observation)?;
    bytes.push(b'\n');
    if bytes.len() > MESSAGE_LIMIT {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "module output exceeds size limit",
        ));
    }
    output.write_all(&bytes)?;
    output.flush()
}

/// Local protocol check. The legacy os_release wire format stays unchanged.
#[derive(Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Envelope {
    id: String,
    protocol: u32,
    schema: String,
    payload: String,
}
impl Envelope {
    pub fn ping(id: &str) -> Self {
        Self {
            id: id.into(),
            protocol: VERSION,
            schema: SCHEMA.into(),
            payload: "ping".into(),
        }
    }
    pub fn pong(self) -> Self {
        Self {
            payload: "pong".into(),
            ..self
        }
    }
    pub fn read(input: impl Read) -> io::Result<Self> {
        decode(input)
    }
    /// Read a ping addressed to this module. Unlike read(), this validates direction,
    /// protocol, schema, message and the independently configured ID.
    pub fn read_ping(input: impl Read, expected_id: &str) -> io::Result<Self> {
        let request = Self::read(input)?;
        if expected_id.is_empty()
            || expected_id.len() > 64
            || !expected_id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"-_".contains(&b))
            || matches!(expected_id, "os_release" | "os-release")
            || request != Self::ping(expected_id)
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "unexpected ping request",
            ));
        }
        Ok(request)
    }
    pub fn write(&self, output: impl Write) -> io::Result<()> {
        encode(output, self)
    }
}

#[cfg(test)]
mod package_contract_tests {
    use super::package_assess::*;

    #[test]
    fn typed_verdicts_follow_only_the_observed_fact() {
        for (observation, expected) in [
            (Observation::Installed("1:2.0-alt1".into()), Verdict::Match),
            (Observation::Installed("2.0-alt2".into()), Verdict::Mismatch),
            (Observation::Missing, Verdict::Missing),
            (Observation::QueryError, Verdict::QueryError),
        ] {
            let request = Request::new("sample", "1:2.0-alt1", observation).unwrap();
            assert_eq!(request.verdict(), expected);
            let mut bytes = Vec::new();
            request.write(&mut bytes).unwrap();
            assert_eq!(Request::read(bytes.as_slice()).unwrap(), request);
        }
    }

    #[test]
    fn refuses_invalid_fields_and_untyped_reply() {
        assert!(Request::new("bad/name", "1-alt1", Observation::Missing).is_err());
        assert!(Request::new("sample", "1\n-alt1", Observation::Missing).is_err());
        assert!(Request::new("sample", "1-alt1", Observation::Installed("1, 2".into())).is_err());
        assert!(Verdict::read(br#"{"installed":true}"#.as_slice()).is_err());
        assert!(Verdict::read(br#""installed""#.as_slice()).is_err());
        assert_eq!(
            Verdict::read(br#""query_error""#.as_slice()).unwrap(),
            Verdict::QueryError
        );
    }
}
