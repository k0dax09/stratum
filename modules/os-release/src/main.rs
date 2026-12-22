use std::io;

use stratum_module_sdk::os_release::{read_observation, write_observation};

fn main() -> io::Result<()> {
    let observation = read_observation(io::stdin().lock())?;
    write_observation(io::stdout().lock(), &observation)
}
