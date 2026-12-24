// Static test-only executable. Uses only stdin, stdout and a bounded sleep.
use std::io::{self, Read, Write};

fn main() -> io::Result<()> {
    let mut request = Vec::new();
    io::stdin().take(513).read_to_end(&mut request)?;
    let output: &[u8] = match option_env!("STRATUM_REPLY_CASE").unwrap_or("ok") {
        "ok" => br#"{"id":"fixture","protocol":1,"schema":"ping","payload":"pong"}"#,
        "wrong-payload" => br#"{"id":"fixture","protocol":1,"schema":"ping","payload":"not-pong"}"#,
        "wrong-protocol" => br#"{"id":"fixture","protocol":2,"schema":"ping","payload":"pong"}"#,
        "malformed" => b"{",
        "oversized" => &[b' '; 513],
        "flood" => &[b' '; 128 * 1024],
        "slow" => {
            std::thread::sleep(std::time::Duration::from_secs(8));
            b""
        }
        _ => unreachable!(),
    };
    io::stdout().write_all(output)
}
