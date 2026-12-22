//! Local exact-install client. The stock agent is not privileged and does not
//! fall back to the old direct installer if the explicitly configured helper is absent.
use crate::contract::{valid_pin, PackagePin};
use std::{fs, io::{Read, Write}, net::Shutdown, os::unix::{fs::{FileTypeExt, MetadataExt}, net::UnixStream}, time::Duration};
const SOCKET: &str = "/run/stratum-package-helper.sock";

pub(crate) fn install(pin: &PackagePin) -> Result<(), &'static str> {
    if !valid_pin(pin) { return Err("invalid exact package pin"); }
    // Only ALT's native RPM/query backend is supported by this protocol.
    crate::alt_packages::package_check_alt(&pin.name)??;
    let meta=fs::symlink_metadata(SOCKET).map_err(|_| "exact package helper unavailable")?;
    if !meta.file_type().is_socket() || meta.uid()!=0 || meta.mode()&0o002!=0 {return Err("unsafe exact helper socket");}
    let sock=UnixStream::connect(SOCKET).map_err(|_| "exact package helper unavailable")?;
    exchange(sock,pin)
}
fn exchange(mut sock: UnixStream,pin:&PackagePin)->Result<(), &'static str> {
    if !valid_pin(pin) {return Err("invalid exact package pin");}
    sock.set_read_timeout(Some(Duration::from_secs(100))).map_err(|_|"helper I/O failed")?;
    sock.set_write_timeout(Some(Duration::from_secs(5))).map_err(|_|"helper I/O failed")?;
    write!(sock,"install-exact\t{}\t{}\n",pin.name,pin.version).map_err(|_|"helper I/O failed")?;
    sock.shutdown(Shutdown::Write).map_err(|_|"helper I/O failed")?;
    let mut reply=Vec::new();
    sock.take(513).read_to_end(&mut reply).map_err(|_|"helper I/O failed")?;
    if reply==format!("OK {}\n",pin.version).as_bytes() { Ok(()) } else {Err("exact package helper denied operation")}
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn exact_install_client_sends_pin_and_requires_exact_reply() {
        for (reply,ok) in [("OK 1.0-alt1\n",true),("OK 1.0-alt2\n",false),("ERR not_approved\n",false),("OK 1.0-alt1\nextra",false)] {
            let (client,mut server)=UnixStream::pair().unwrap();
            let reply=reply.to_owned();
            let listener=std::thread::spawn(move||{let mut input=String::new();server.read_to_string(&mut input).unwrap();assert_eq!(input,"install-exact\tfixture\t1.0-alt1\n");server.write_all(reply.as_bytes()).unwrap();});
            assert_eq!(exchange(client,&PackagePin{name:"fixture".into(),version:"1.0-alt1".into()}).is_ok(),ok);
            listener.join().unwrap();
        }
    }
}
