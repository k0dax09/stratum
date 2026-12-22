use std::{
    fs::File,
    io::{Read, Result as IoResult},
    process::{Command, Output, Stdio},
};

pub(crate) fn read_text(path: &str, limit: u64) -> IoResult<String> {
    let mut text = String::new();
    File::open(path)?
        .take(limit + 1)
        .read_to_string(&mut text)?;
    if text.len() as u64 > limit {
        return Err(std::io::Error::other("system file exceeds size limit"));
    }
    Ok(text)
}

pub(crate) fn os_field<'a>(text: &'a str, key: &str) -> Option<&'a str> {
    let value = text
        .lines()
        .filter_map(|line| line.split_once('='))
        .rfind(|(name, _)| *name == key)?
        .1
        .trim();
    let value = value
        .strip_prefix('"')
        .and_then(|inner| inner.strip_suffix('"'))
        .or_else(|| {
            value
                .strip_prefix('\'')
                .and_then(|inner| inner.strip_suffix('\''))
        })
        .unwrap_or(value);
    (!value.is_empty() && value.len() <= 128 && !value.chars().any(char::is_control))
        .then_some(value)
}

pub(crate) fn system_command(path: &str, args: &[&str]) -> IoResult<Output> {
    timed_command("10s", path, args)
}

pub(crate) fn timed_command(seconds: &str, path: &str, args: &[&str]) -> IoResult<Output> {
    Command::new("/usr/bin/timeout")
        .args(["--kill-after=2s", seconds, path])
        .args(args)
        .env_clear()
        .env("LC_ALL", "C")
        .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
        .stdin(Stdio::null())
        .output()
}
