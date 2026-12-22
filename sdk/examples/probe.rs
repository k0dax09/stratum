use std::io;
use stratum_module_sdk::Envelope;

fn main() -> io::Result<()> {
    let request = Envelope::read_ping(io::stdin().lock(), "probe")?;
    request.pong().write(io::stdout().lock())
}
