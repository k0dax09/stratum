//! Executable experiment: only usable in a marked, no-NIC ALT p11 test VM.
//! Never installed by Stratum packaging and intentionally not a general package updater.
use std::{fs::{self, File, OpenOptions}, io::{Read, Write}, os::{fd::{AsRawFd, FromRawFd}, unix::{fs::{MetadataExt, OpenOptionsExt}, net::UnixStream}}, path::{Path, PathBuf}, process::{Command, Output, Stdio}, time::Duration};
use stratum_package_helper_experiment::{authorize, authorize_update, check_peer_uid, parse_policy, parse_request, parse_update_permit, parse_update_request, update_current, Approved, UpdateDecision, MAX_FRAME};
const ROOT: &str = "/var/lib/stratum-package-helper-experiment";
type Result<T> = std::result::Result<T, &'static str>;

fn command(seconds: &str, path: &str, args: &[&str]) -> Result<Output> {
    Command::new("/usr/bin/timeout").args(["--kill-after=2s", seconds, path]).args(args)
        .env_clear().env("LC_ALL", "C").env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
        .stdin(Stdio::null()).output().map_err(|_| "command_failed")
}
fn success(seconds: &str, path: &str, args: &[&str]) -> Result<String> {
    let out=command(seconds,path,args)?;
    if !out.status.success() { return Err("command_failed"); }
    String::from_utf8(out.stdout).map_err(|_| "command_failed")
}
fn btrfs_fixture() -> Result<bool> {
    let cmd=fs::read_to_string("/proc/cmdline").map_err(|_|"not_fixture")?;
    Ok(cmd.split_whitespace().any(|x|x=="stratum_btrfs_helper_fixture=1"))
}
fn ensure_fixture() -> Result<()> {
    if unsafe { libc::getuid() } != 0 || unsafe { libc::geteuid() } != 0 { return Err("root_required"); }
    let os=fs::read_to_string("/etc/os-release").map_err(|_| "not_fixture")?;
    if !os.lines().any(|l| l=="ALT_BRANCH_ID=p11" || l=="ALT_BRANCH_ID=\"p11\"") { return Err("not_fixture"); }
    let cmd=fs::read_to_string("/proc/cmdline").map_err(|_| "not_fixture")?;
    if !cmd.split_whitespace().any(|x| x=="stratum_d3_helper_fixture=1") { return Err("not_fixture"); }
    if btrfs_fixture()? {
        if !cmd.split_whitespace().any(|x|x=="stratum_btrfs_phase=update") ||
            success("5s","/usr/bin/findmnt",&["-n","-o","FSTYPE,FSROOT","/"])?.split_whitespace().collect::<Vec<_>>() != ["btrfs","/@"] ||
            success("5s","/usr/bin/findmnt",&["-n","-o","SOURCE,FSTYPE,FSROOT","/mnt/stratum-root-top"])?.split_whitespace().collect::<Vec<_>>() != ["/dev/vda","btrfs","/"] {
            return Err("not_fixture");
        }
    } else if success("5s","/usr/bin/findmnt",&["-n","-o","SOURCE,FSTYPE","/"])?.split_whitespace().collect::<Vec<_>>() != ["/dev/vda","ext4"] { return Err("not_fixture"); }
    let devices=fs::read_dir("/sys/class/net").map_err(|_| "not_fixture")?.map(|e| e.map(|e|e.file_name())).collect::<std::io::Result<Vec<_>>>().map_err(|_| "not_fixture")?;
    if devices.len()!=1 || devices[0]!="lo" { return Err("not_fixture"); }
    Ok(())
}
fn safe_dir(path: &Path) -> Result<()> {
    let m=fs::symlink_metadata(path).map_err(|_| "unsafe_directory")?;
    if !m.is_dir() || m.uid()!=0 || m.mode() & 0o022 !=0 { return Err("unsafe_directory"); }
    Ok(())
}
fn safe_file(path: &Path) -> Result<File> {
    let f=OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW|libc::O_CLOEXEC).open(path).map_err(|_| "unsafe_file")?;
    let m=f.metadata().map_err(|_| "unsafe_file")?;
    if !m.is_file() || m.uid()!=0 || m.mode() & 0o022 !=0 || m.nlink()!=1 { return Err("unsafe_file"); }
    Ok(f)
}
fn peer_uid(sock: &UnixStream) -> Result<u32> {
    let mut cred=libc::ucred{pid:0,uid:0,gid:0};
    let mut len=std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    let rc=unsafe { libc::getsockopt(sock.as_raw_fd(),libc::SOL_SOCKET,libc::SO_PEERCRED,(&mut cred as *mut libc::ucred).cast(),&mut len) };
    if rc!=0 || len as usize != std::mem::size_of::<libc::ucred>() { return Err("peer_denied"); }
    Ok(cred.uid)
}
fn expected_uid() -> Result<u32> {
    success("5s","/usr/bin/id",&["-u","stratum-agent"])?.trim().parse().map_err(|_| "peer_denied")
}
fn installed(name: &str) -> Result<Option<String>> {
    let out=command("10s","/usr/bin/rpm",&["-q","--queryformat","%{NAME}\\t%{EVR}\\n","--",name])?;
    let stdout=String::from_utf8(out.stdout).map_err(|_| "rpm_query")?;
    let stderr=String::from_utf8(out.stderr).map_err(|_| "rpm_query")?;
    if out.status.code()==Some(1) && ((stderr.is_empty() && stdout.trim_end()==format!("package {name} is not installed")) || (stdout.is_empty() && stderr.trim_end()==format!("package {name} is not installed"))) { return Ok(None); }
    if !out.status.success() || !stderr.is_empty() { return Err("rpm_query"); }
    let mut fields=stdout.trim_end().split('\t');
    if fields.next()!=Some(name) {return Err("rpm_query");}
    let v=fields.next().ok_or("rpm_query")?;
    if fields.next().is_some() || v.contains('\n') {return Err("rpm_query");}
    Ok(Some(v.into()))
}
fn verified_artifact(root:&Path, approved:&Approved, name:&str, version:&str)->Result<PathBuf>{
    let artifact=root.join(&approved.artifact);
    let _artifact_file=safe_file(&artifact)?;
    let path=artifact.to_str().ok_or("unsafe_file")?;
    let digest=success("10s","/usr/bin/sha256sum",&["--",path])?;
    if digest.split_whitespace().next()!=Some(&approved.digest) { return Err("digest_mismatch"); }
    let trust=root.join("trust"); let verify=root.join("verify");
    let fingerprints=success("10s","/usr/bin/gpg",&["--homedir",trust.to_str().unwrap(),"--batch","--with-colons","--fingerprint"])?;
    let fprs:Vec<_>=fingerprints.lines().filter(|line|line.starts_with("fpr:")).filter_map(|line|line.split(':').nth(9)).collect();
    if fprs != [approved.fingerprint.as_str()] {return Err("key_mismatch");}
    let id=approved.fingerprint[32..].to_ascii_lowercase();
    let keys=success("10s","/usr/bin/rpm",&["--dbpath",verify.to_str().unwrap(),"-q","gpg-pubkey","--queryformat","%{VERSION}\\n"])?;
    if keys.trim_end()!=id {return Err("key_mismatch");}
    let verified=success("10s","/usr/bin/rpm",&["--dbpath",verify.to_str().unwrap(),"-Kv","--",path])?;
    if !verified.to_ascii_lowercase().lines().any(|line|line.contains("rsa/") && line.contains(&format!("key id {id}: ok"))) {return Err("signature_denied");}
    let metadata=success("10s","/usr/bin/rpm",&["-qp","--queryformat","%{NAME}\\t%{EVR}\\t%{ARCH}\\n","--",path])?;
    if metadata.trim_end()!=format!("{}\t{}\tnoarch",name,version) {return Err("package_mismatch");}
    if !success("10s","/usr/bin/rpm",&["-qp","--scripts","--",path])?.trim().is_empty() {return Err("scripts_denied");}
    Ok(artifact)
}
fn verify_bound_btrfs(permit:&stratum_package_helper_experiment::UpdatePermit) -> Result<()> {
    use stratum_package_helper_experiment::btrfs_evidence::{Receipt,inspect_dir};
    let top=Path::new("/mnt/stratum-root-top");
    safe_dir(top)?;
    let file=top.join("stratum-receipt.tsv");
    let mut data=Vec::new();
    safe_file(&file)?.take(513).read_to_end(&mut data).map_err(|_|"snapshot_required")?;
    let receipt=Receipt::decode(std::str::from_utf8(&data).map_err(|_|"snapshot_required")?)?;
    let digest=success("5s","/usr/bin/sha256sum",&["--",file.to_str().ok_or("unsafe_file")?])?;
    let digest=digest.split_whitespace().next().ok_or("snapshot_binding_mismatch")?;
    let root=inspect_dir(Path::new("/"))?;
    let snapshot=inspect_dir(&top.join("root-before"))?;
    receipt.authorize_bound(&permit.snapshot,digest,&permit.base_digest,&root,&snapshot)
}
fn handle(sock: &mut UnixStream) -> Result<String> {
    check_peer_uid(peer_uid(sock)?, expected_uid()?)?;
    let mut frame=Vec::new();
    (&mut *sock).take((MAX_FRAME+1) as u64).read_to_end(&mut frame).map_err(|_| "invalid_frame")?;
    let root=Path::new(ROOT);
    safe_dir(root)?;
    safe_dir(&root.join("trust"))?;
    safe_dir(&root.join("verify"))?;
    let lock_path=root.join("lock");
    let lock=OpenOptions::new().write(true).create(true).mode(0o600).custom_flags(libc::O_NOFOLLOW|libc::O_CLOEXEC).open(&lock_path).map_err(|_| "lock_failed")?;
    let m=lock.metadata().map_err(|_| "lock_failed")?;
    if !m.is_file() || m.uid()!=0 || m.mode()&0o022!=0 || m.nlink()!=1 { return Err("lock_failed"); }
    if unsafe {libc::flock(lock.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB)}!=0 { return Err("busy"); }
    if frame.starts_with(b"update-exact\t") {
        let request=parse_update_request(&frame)?;
        if request.name!="stratum-rollout-fixture" {return Err("not_approved");}
        let mut raw=Vec::new();
        safe_file(&root.join("update.tsv"))?.take(8193).read_to_end(&mut raw).map_err(|_|"invalid_policy")?;
        let permit=parse_update_permit(&raw)?;
        let mut receipt=Vec::new();
        let file=safe_file(&root.join("snapshot.tsv")).map_err(|_|"snapshot_required")?;
        file.take(513).read_to_end(&mut receipt).map_err(|_|"snapshot_required")?;
        let approved=authorize_update(&permit,&request,Some(&receipt))?;
        if btrfs_fixture()? { verify_bound_btrfs(&permit)?; }
        let artifact=verified_artifact(root,approved,&request.name,&request.to)?;
        let path=artifact.to_str().ok_or("unsafe_file")?;
        match update_current(&request,installed(&request.name)?.as_deref())? {
            UpdateDecision::Already=>Ok(request.to),
            UpdateDecision::Apply=>{
                // The exact local signed artifact is the only target; no downgrade, force, removing dependencies or arbitrary arguments.
                success("90s","/usr/bin/rpm",&["-U","--",path])?;
                if installed(&request.name)?.as_deref()!=Some(request.to.as_str()) {return Err("update_not_confirmed");}
                Ok(request.to)
            }
        }
    } else {
        let request=parse_request(&frame)?;
        if request.name!="stratum-rollout-fixture" { return Err("not_approved"); }
        let mut raw=Vec::new();
        safe_file(&root.join("policy.tsv"))?.take(8193).read_to_end(&mut raw).map_err(|_| "invalid_policy")?;
        let policy=parse_policy(&raw)?;
        let approved=authorize(&policy,&request)?;
        let artifact=verified_artifact(root,approved,&request.name,&request.version)?;
        let path=artifact.to_str().ok_or("unsafe_file")?;
        if let Some(v)=installed(&request.name)? { return if v==request.version {Ok(v)} else {Err("upgrade_denied")}; }
        success("90s","/usr/bin/rpm",&["-i","--",path])?;
        if installed(&request.name)?.as_deref()!=Some(request.version.as_str()) {return Err("install_not_confirmed");}
        Ok(request.version)
    }
}

fn main() {
    if let Err(code)=ensure_fixture() {eprintln!("package-helper experiment: {code}");std::process::exit(1);}
    // systemd Accept=yes, StandardInput=socket: one authenticated local connection.
    let mut sock=unsafe { UnixStream::from_raw_fd(0) };
    if sock.set_read_timeout(Some(Duration::from_secs(2))).is_err() || sock.set_write_timeout(Some(Duration::from_secs(2))).is_err() {return;}
    let response=match handle(&mut sock) {Ok(v)=>format!("OK {v}\n"),Err(code)=>{eprintln!("package-helper experiment: {code}");format!("ERR {code}\n")}};
    let _=sock.write_all(response.as_bytes());
}
