use std::io;
use stratum_module_sdk::Envelope;

fn main() -> io::Result<()> {
    let request = Envelope::read(io::stdin().lock())?;
    if request != Envelope::ping("probe") {
        return Err(io::Error::other("unexpected request"));
    }
    request.pong().write(io::stdout().lock())
}
