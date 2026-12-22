use std::io;
use stratum_module_sdk::package_assess::Request;

fn main() -> io::Result<()> {
    Request::read(io::stdin().lock())?
        .verdict()
        .write(io::stdout().lock())
}
