//! JSON over standard input and output for Stratum modules.

pub mod os_release {
    use std::io::{self, Read, Write};

    use serde::{Deserialize, Serialize};

    pub const MODULE_ID: &str = "os_release";
    pub const PROTOCOL_VERSION: u32 = 1;
    pub const PERMISSION: &str = "os_release.read";
    pub const MESSAGE_LIMIT: usize = 512;

    /// OS metadata provided by the agent. Protocol v1 expects these fields back.
    #[derive(Debug, Deserialize, Eq, PartialEq, Serialize)]
    #[serde(deny_unknown_fields)]
    pub struct Observation {
        pub id: String,
        pub version_id: Option<String>,
    }

    /// Reads a complete JSON observation. The agent closes stdin after the message.
    pub fn read_observation(input: impl Read) -> io::Result<Observation> {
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

    /// Writes one JSON observation and flushes stdout for the agent.
    pub fn write_observation(mut output: impl Write, observation: &Observation) -> io::Result<()> {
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
