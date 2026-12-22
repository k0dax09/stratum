//! Local exact-install client. The stock agent is not privileged and does not
//! fall back to the old direct installer if the explicitly configured helper is absent.
use crate::contract::{valid_pin, valid_update_pin, PackagePin, PackageUpdatePin};
use std::{
    fs,
    io::{Read, Write},
    net::Shutdown,
    os::unix::{
        fs::{FileTypeExt, MetadataExt},
        net::UnixStream,
    },
    time::Duration,
};
const SOCKET: &str = "/run/stratum-package-helper.sock";

fn local_socket(name: &str) -> Result<UnixStream, &'static str> {
    crate::alt_packages::package_check_alt(name)??;
    let meta = fs::symlink_metadata(SOCKET).map_err(|_| "exact package helper unavailable")?;
    if !meta.file_type().is_socket() || meta.uid() != 0 || meta.mode() & 0o002 != 0 {
        return Err("unsafe exact helper socket");
    }
    UnixStream::connect(SOCKET).map_err(|_| "exact package helper unavailable")
}
pub(crate) fn install(pin: &PackagePin) -> Result<(), &'static str> {
    if !valid_pin(pin) {
        return Err("invalid exact package pin");
    }
    exchange(local_socket(&pin.name)?, pin)
}
pub(crate) fn update(pin: &PackageUpdatePin) -> Result<(), &'static str> {
    if !valid_update_pin(pin) {
        return Err("invalid exact update pin");
    }
    update_exchange(local_socket(&pin.name)?, pin)
}
fn exchange(sock: UnixStream, pin: &PackagePin) -> Result<(), &'static str> {
    if !valid_pin(pin) {
        return Err("invalid exact package pin");
    }
    exchange_frame(
        sock,
        &format!("install-exact\t{}\t{}\n", pin.name, pin.version),
        &pin.version,
    )
}
fn update_exchange(sock: UnixStream, pin: &PackageUpdatePin) -> Result<(), &'static str> {
    if !valid_update_pin(pin) {
        return Err("invalid exact update pin");
    }
    exchange_frame(
        sock,
        &format!(
            "update-exact\t{}\t{}\t{}\t{}\n",
            pin.name, pin.from_version, pin.version, pin.snapshot_id
        ),
        &pin.version,
    )
}
fn exchange_frame(mut sock: UnixStream, frame: &str, expected: &str) -> Result<(), &'static str> {
    sock.set_read_timeout(Some(Duration::from_secs(100)))
        .map_err(|_| "helper I/O failed")?;
    sock.set_write_timeout(Some(Duration::from_secs(5)))
        .map_err(|_| "helper I/O failed")?;
    sock.write_all(frame.as_bytes())
        .map_err(|_| "helper I/O failed")?;
    sock.shutdown(Shutdown::Write)
        .map_err(|_| "helper I/O failed")?;
    let mut reply = Vec::new();
    sock.take(513)
        .read_to_end(&mut reply)
        .map_err(|_| "helper I/O failed")?;
    if reply == format!("OK {expected}\n").as_bytes() {
        Ok(())
    } else {
        Err("exact package helper denied operation")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn exact_update_client_sends_source_target_snapshot_and_requires_target_reply() {
        let (client, mut server) = UnixStream::pair().unwrap();
        let listener = std::thread::spawn(move || {
            let mut input = String::new();
            server.read_to_string(&mut input).unwrap();
            assert_eq!(
                input,
                "update-exact\tfixture\t1.0-alt1\t2.0-alt1\t1234567890abcdef1234567890abcdef\n"
            );
            server.write_all(b"OK 2.0-alt1\n").unwrap();
        });
        let pin = PackageUpdatePin {
            name: "fixture".into(),
            from_version: "1.0-alt1".into(),
            version: "2.0-alt1".into(),
            snapshot_id: "1234567890abcdef1234567890abcdef".into(),
        };
        assert!(update_exchange(client, &pin).is_ok());
        listener.join().unwrap();
    }
    #[test]
    fn exact_install_client_sends_pin_and_requires_exact_reply() {
        for (reply, ok) in [
            ("OK 1.0-alt1\n", true),
            ("OK 1.0-alt2\n", false),
            ("ERR not_approved\n", false),
            ("OK 1.0-alt1\nextra", false),
        ] {
            let (client, mut server) = UnixStream::pair().unwrap();
            let reply = reply.to_owned();
            let listener = std::thread::spawn(move || {
                let mut input = String::new();
                server.read_to_string(&mut input).unwrap();
                assert_eq!(input, "install-exact\tfixture\t1.0-alt1\n");
                server.write_all(reply.as_bytes()).unwrap();
            });
            assert_eq!(
                exchange(
                    client,
                    &PackagePin {
                        name: "fixture".into(),
                        version: "1.0-alt1".into()
                    }
                )
                .is_ok(),
                ok
            );
            listener.join().unwrap();
        }
    }
}
