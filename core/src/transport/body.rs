//! A bounded protocol body reader, independent of JSON and transport framing.
use std::{
    error::Error,
    io::{self, Read},
};

#[derive(Debug)]
pub(crate) enum ReadError {
    Io(io::Error),
    TooLarge,
}

impl ReadError {
    /// Preserve I/O errors for callers that already exposed their type.
    pub(crate) fn into_boxed(self, oversized: &'static str) -> Box<dyn Error> {
        match self {
            Self::Io(error) => Box::new(error),
            Self::TooLarge => oversized.into(),
        }
    }

    /// Keep deliberately redacted domain errors redacted.
    pub(crate) fn redacted(
        self,
        read_failed: &'static str,
        oversized: &'static str,
    ) -> &'static str {
        match self {
            Self::Io(_) => read_failed,
            Self::TooLarge => oversized,
        }
    }
}

pub(crate) fn read_bounded(input: impl Read, limit: u64) -> Result<Vec<u8>, ReadError> {
    let mut bytes = Vec::new();
    input
        .take(limit.saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(ReadError::Io)?;
    if bytes.len() as u64 > limit {
        return Err(ReadError::TooLarge);
    }
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{self, Cursor, Read};

    #[test]
    fn exact_limits_zero_eof_and_single_extra_byte() {
        assert_eq!(read_bounded(&b""[..], 0).unwrap(), b"");
        assert_eq!(read_bounded(&b"ab"[..], 5).unwrap(), b"ab");
        assert_eq!(read_bounded(&b"abcde"[..], 5).unwrap(), b"abcde");
        assert!(matches!(
            read_bounded(&b"x"[..], 0),
            Err(ReadError::TooLarge)
        ));

        let mut over = Cursor::new(b"abcdefghi");
        assert!(matches!(
            read_bounded(&mut over, 5),
            Err(ReadError::TooLarge)
        ));
        assert_eq!(over.position(), 6, "never consume more than limit+1");
    }

    struct Chunked<R>(R);
    impl<R: Read> Read for Chunked<R> {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            let max = buf.len().min(1);
            self.0.read(&mut buf[..max])
        }
    }

    #[test]
    fn short_reads_and_failure_preserve_io_kind() {
        assert_eq!(read_bounded(Chunked(&b"abcd"[..]), 4).unwrap(), b"abcd");
        let source = Cursor::new(b"ab").chain(Failing);
        match read_bounded(source, 4).unwrap_err() {
            ReadError::Io(error) => assert_eq!(error.kind(), io::ErrorKind::ConnectionReset),
            ReadError::TooLarge => panic!("I/O failure must not become size rejection"),
        }
    }

    struct Failing;
    impl Read for Failing {
        fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
            Err(io::Error::new(io::ErrorKind::ConnectionReset, "fixture"))
        }
    }

    #[test]
    fn domain_error_mapping_preserves_or_redacts_io() {
        let err = ReadError::Io(io::Error::new(io::ErrorKind::UnexpectedEof, "fixture"));
        let error = err.into_boxed("oversized");
        assert_eq!(
            error.downcast_ref::<io::Error>().unwrap().kind(),
            io::ErrorKind::UnexpectedEof
        );
        assert_eq!(
            ReadError::TooLarge.into_boxed("oversized").to_string(),
            "oversized"
        );
        let err = ReadError::Io(io::Error::other("sensitive fixture"));
        assert_eq!(err.redacted("read failed", "oversized"), "read failed");
        assert_eq!(
            ReadError::TooLarge.redacted("read failed", "oversized"),
            "oversized"
        );
    }
}
