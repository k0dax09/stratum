#!/usr/bin/env python3
"""Exact, offline, disposable native candidate preflight.

Default is read-only: no QEMU, systemd or package execution. The explicit
run switch dispatches only fixed checked-in lab runners, never host targets.
SHA pins assert exact bytes, not source provenance, OS origin or native PASS.
"""
import argparse
import fcntl
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import shutil
import signal
import stat
import subprocess
import sys

REPO=Path(__file__).resolve().parents[3]
# Use the same static artifact shape validation as the offline module signer.
sys.dont_write_bytecode=True
sys.path.insert(0,str(REPO/"sdk"))
from pack_release import static_elf
MIB=1024*1024
GIB=1024*MIB
PROFILES={
    "service-lease-v2":{
        "core":("elf",256*MIB),"helper":("elf",64*MIB),"service_seed":("ext4",32*GIB),
        "kernel":("kernel",64*MIB),"early":("gzip",256*MIB),
    },
    "signed-module":{
        "core":("elf",256*MIB),"seed_server":("ext4",32*GIB),"seed_test":("ext4",32*GIB),
        "seed_control":("ext4",32*GIB),"kernel":("kernel",64*MIB),"early":("gzip",256*MIB),
        "package_assess":("static_elf",8*MIB),"rust_probe":("static_elf",8*MIB),
        "go_report":("static_elf",8*MIB),"rust_report":("static_elf",8*MIB),"runtime":("tree",256*MIB),
    },
}
CLEAN={"PATH":"/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin","LC_ALL":"C","TZ":"UTC","GIT_OPTIONAL_LOCKS":"0"}
if "HOME" in os.environ:CLEAN["HOME"]=os.environ["HOME"]


class Refused(Exception):
    pass


def require(condition,message):
    if not condition:raise Refused(message)


def unique_object(pairs):
    result={}
    for key,value in pairs:
        require(key not in result,"duplicate manifest key")
        result[key]=value
    return result


def identity(info):
    return (info.st_dev,info.st_ino,info.st_mode,info.st_size,info.st_mtime_ns,info.st_ctime_ns,info.st_nlink)


def artifact_path(repo,raw):
    require(isinstance(raw,str) and len(raw)<=512 and "\0" not in raw,"invalid artifact path")
    p=PurePosixPath(raw)
    require(not p.is_absolute() and p.as_posix()==raw and ".." not in p.parts and
            len(p.parts)>2 and p.parts[:2]==("core","target"),"artifact must be project-local under core/target")
    path=repo
    for name in p.parts:
        # Existing debugfs fixture runners embed project-local basenames in
        # command strings; prohibit quoting, whitespace and shell metacharacters.
        require(re.fullmatch(r"[A-Za-z0-9._-]+",name) is not None and name not in (".",".."),
                "invalid artifact path component")
        path=path/name
        try:info=path.lstat()
        except OSError:raise Refused("artifact missing or unavailable") from None
        require(not stat.S_ISLNK(info.st_mode) and not info.st_mode&0o022 and info.st_uid==os.getuid(),
                "artifact path must be real and owner-protected")
    return path


def fingerprint(path,limit,kind):
    initial=path.lstat()
    require(stat.S_ISREG(initial.st_mode) and initial.st_nlink==1 and
            initial.st_uid==os.getuid() and not initial.st_mode&0o022 and
            0<initial.st_size<=limit,"unsafe or oversized artifact")
    fd=os.open(path,os.O_RDONLY|os.O_NONBLOCK|os.O_NOFOLLOW|os.O_CLOEXEC)
    with os.fdopen(fd,"rb") as file:
        require(identity(os.fstat(file.fileno()))==identity(initial),"artifact changed before read")
        first=file.read(4096)
        if kind=="elf":
            require(first.startswith(b"\x7fELF\x02\x01\x01") and len(first)>=64 and
                    first[16:18] in (b"\x02\x00",b"\x03\x00") and first[18:20]==b"\x3e\x00",
                    "expected ELF64 little-endian x86-64 executable")
        elif kind=="ext4":require(first[1080:1082]==b"\x53\xef","expected raw ext4 fixture seed")
        elif kind=="kernel":require(first[0x202:0x206]==b"HdrS","expected x86 Linux boot kernel")
        elif kind=="gzip":require(first.startswith(b"\x1f\x8b"),"expected matching gzip initrd")
        digest=hashlib.sha256(first);size=len(first)
        static_data=bytearray(first) if kind=="static_elf" else None
        while chunk:=file.read(MIB):
            size+=len(chunk);require(size<=limit,"artifact exceeds bound")
            digest.update(chunk)
            if static_data is not None:static_data.extend(chunk)
        if static_data is not None:
            require(static_elf(static_data),"expected static Linux x86-64 module ELF without PT_INTERP")
        require(size==initial.st_size and identity(os.fstat(file.fileno()))==identity(initial)
                and identity(path.lstat())==identity(initial),"artifact changed during read")
    return size,digest.hexdigest(),(initial.st_dev,initial.st_ino)


def tree_fingerprint(path,limit):
    require(path.is_dir() and path.name=="python3","runtime must be pinned python3 tree")
    records=[];total=0;identities=set()
    def walk(parent):
        nonlocal total
        initial=parent.lstat()
        require(stat.S_ISDIR(initial.st_mode) and initial.st_uid==os.getuid() and
                not initial.st_mode&0o022,"unsafe runtime directory")
        for item in sorted(parent.iterdir()):
            info=item.lstat();rel=item.relative_to(path).as_posix()
            require(len(records)<20000 and len(rel)<=512 and not any(ord(c)<32 or ord(c)==127 for c in rel),
                    "runtime tree exceeds shape bound")
            require(not stat.S_ISLNK(info.st_mode) and info.st_uid==os.getuid() and
                    not info.st_mode&0o022 and not info.st_mode&0o7000,"unsafe runtime entry")
            mode=stat.S_IMODE(info.st_mode)
            if stat.S_ISDIR(info.st_mode):
                records.append([rel,"dir",mode,0,""]);walk(item)
            else:
                # The generated interpreter root contains valid empty module placeholders.
                if info.st_size==0:
                    require(stat.S_ISREG(info.st_mode) and info.st_nlink==1,"unsafe empty runtime entry")
                    size=0;digest=hashlib.sha256(b"").hexdigest();inode=(info.st_dev,info.st_ino)
                else:size,digest,inode=fingerprint(item,limit,"data")
                require(inode not in identities,"runtime aliases another file")
                identities.add(inode)
                total+=size;require(total<=limit,"runtime exceeds byte bound")
                records.append([rel,"file",mode,size,digest])
        require(identity(parent.lstat())==identity(initial),"runtime directory changed during read")
    walk(path)
    require(records,"empty runtime tree")
    records.sort(key=lambda v:v[0])
    raw=(json.dumps(records,separators=(",",":"),ensure_ascii=True)+"\n").encode()
    info=path.lstat()
    return total,hashlib.sha256(raw).hexdigest(),(info.st_dev,info.st_ino)


def git(repo,*args):
    return subprocess.check_output(["git","-c","core.fsmonitor=false","-c","core.untrackedCache=false","-C",repo,*args],text=True,env=CLEAN,timeout=15).strip()


def validate_profile_paths(profile,paths):
    for key in ("core","helper"):
        if key in paths:require(paths[key].stat().st_mode&stat.S_IXUSR,"native binary must be executable")
    if profile=="signed-module":
        seed_dir=paths["seed_server"].parent
        require(all(paths["seed_"+role]==seed_dir/(role+".ext4") for role in ("server","test","control")),
                "three distinct role seeds must have exact names in one directory")


def validate(repo,manifest):
    require(repo.is_dir() and repo.resolve(strict=True)==repo and
            not any(c.isspace() or c in '"\'' for c in str(repo)),
            "repository path must be real and usable by fixed debugfs runners")
    require(manifest.is_absolute(),"manifest path must be absolute in core/target")
    try:rel=manifest.relative_to(repo).as_posix()
    except ValueError:raise Refused("manifest must be project-local") from None
    path=artifact_path(repo,rel)
    require(path.parent.stat().st_mode&0o777==0o700,
            "manifest requires a private 0700 project input directory")
    require(path.is_file() and path.stat().st_nlink==1 and path.stat().st_size<=64*1024,
            "unsafe manifest file")
    # Manifest read at most 64KiB and checked strictly for duplicate keys.
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC)
    with os.fdopen(fd,"rb") as file:
        raw=file.read(64*1024+1)
    require(0<len(raw)<=64*1024,"manifest exceeds size bound")
    try:doc=json.loads(raw,object_pairs_hook=unique_object)
    except (ValueError,UnicodeError):raise Refused("invalid candidate manifest") from None
    require(isinstance(doc,dict) and set(doc)=={"schema","commit","profile","artifacts"} and
            type(doc["schema"]) is int and doc["schema"]==1 and isinstance(doc["commit"],str) and
            re.fullmatch("[0-9a-f]{40}",doc["commit"]) and isinstance(doc["profile"],str) and
            doc["profile"] in PROFILES and isinstance(doc["artifacts"],dict),"invalid candidate manifest shape")
    require(git(repo,"rev-parse","HEAD")==doc["commit"],"candidate HEAD does not match exact pin")
    require(not git(repo,"status","--porcelain","--untracked-files=normal"),"candidate checkout is not clean")
    expected=PROFILES[doc["profile"]]
    require(set(doc["artifacts"])==set(expected),"candidate artifact set does not match fixed profile")
    seen=set();paths={}
    for key,(kind,limit) in expected.items():
        entry=doc["artifacts"][key]
        require(isinstance(entry,dict) and set(entry)=={"path","size","sha256"} and
                type(entry["size"]) is int and 0<entry["size"]<=limit and isinstance(entry["sha256"],str)
                and re.fullmatch("[0-9a-f]{64}",entry["sha256"]),"invalid artifact pin")
        artifact=artifact_path(repo,entry["path"])
        require(artifact.is_relative_to(path.parent),"artifact outside the manifest's private input directory")
        if kind=="tree":size,digest,inode=tree_fingerprint(artifact,limit)
        else:size,digest,inode=fingerprint(artifact,limit,kind)
        require(size==entry["size"] and digest==entry["sha256"],"artifact size or SHA-256 mismatch")
        require(inode not in seen,"candidate artifacts alias one another")
        seen.add(inode);paths[key]=artifact
    validate_profile_paths(doc["profile"],paths)
    require(git(repo,"rev-parse","HEAD")==doc["commit"] and not git(repo,"status","--porcelain","--untracked-files=normal"),
            "checkout changed during preflight")
    return {**doc,"status":"preflight_only","native_acceptance":False}


def record(repo,manifest,profile,assignments):
    require(profile in PROFILES,"select fixed candidate profile")
    expected=PROFILES[profile]
    rels={}
    for value in assignments:
        key,sep,relative=value.partition("=")
        require(sep and key in expected and key not in rels,"invalid or repeated artifact role")
        rels[key]=relative
    require(set(rels)==set(expected),"candidate artifact set does not match fixed profile")
    commit=git(repo,"rev-parse","HEAD")
    require(re.fullmatch("[0-9a-f]{40}",commit) and not git(repo,"status","--porcelain","--untracked-files=normal"),
            "candidate checkout is not clean")
    require(manifest.is_absolute(),"manifest output must be absolute in core/target")
    try:relative=manifest.parent.relative_to(repo).as_posix()
    except ValueError:raise Refused("manifest output must be project-local") from None
    parent=artifact_path(repo,relative)
    require(parent.is_dir() and parent.stat().st_mode&0o777==0o700 and
            re.fullmatch(r"[A-Za-z0-9._-]+",manifest.name) and manifest.suffix==".json",
            "manifest needs new JSON name in existing private project directory")
    require(not manifest.exists() and not manifest.is_symlink(),"manifest already exists")
    entries={};seen=set();paths={}
    for key,(kind,limit) in expected.items():
        path=artifact_path(repo,rels[key])
        require(path.is_relative_to(parent),"artifact outside the manifest's private input directory")
        if kind=="tree":size,digest,inode=tree_fingerprint(path,limit)
        else:size,digest,inode=fingerprint(path,limit,kind)
        require(0<size<=limit,"invalid artifact size")
        require(inode not in seen,"candidate artifacts alias one another")
        seen.add(inode);paths[key]=path
        entries[key]={"path":rels[key],"size":size,"sha256":digest}
    validate_profile_paths(profile,paths)
    doc={"schema":1,"commit":commit,"profile":profile,"artifacts":entries}
    require(git(repo,"rev-parse","HEAD")==commit and not git(repo,"status","--porcelain","--untracked-files=normal"),
            "checkout changed while recording pins")
    fd=os.open(manifest,os.O_CREAT|os.O_EXCL|os.O_WRONLY|os.O_NOFOLLOW|os.O_CLOEXEC,0o600)
    with os.fdopen(fd,"w") as f:
        f.write(json.dumps(doc,indent=2,sort_keys=True)+"\n");f.flush();os.fsync(f.fileno())
    # A recording is not acceptance. Re-run normal verification explicitly
    # before executing the fixed native runner.
    return {**doc,"status":"pins_recorded_only","native_acceptance":False}


def runner_plan(repo,validated):
    paths={k:str(repo/v["path"]) for k,v in validated["artifacts"].items()}
    e={**CLEAN,"STRATUM_ALT_QEMU_KERNEL":paths["kernel"],"STRATUM_ALT_QEMU_EARLY":paths["early"]}
    if validated["profile"]=="service-lease-v2":
        runner=repo/"tests/alt-p11/rollout/alt-p11-service-operations-e2e-qemu.sh"
        e.update(STRATUM_ALT_SERVICE_PG_SEED=paths["service_seed"],
                 STRATUM_ALT_SERVICE_PG_TRANSPORT_BINARY=paths["core"],
                 STRATUM_ALT_SERVICE_HELPER_BINARY=paths["helper"],STRATUM_ALT_SERVICE_LEASE_PROFILE="2")
    else:
        runner=repo/"tests/alt-p11/modules/alt-p11-module-lifecycle-qemu.sh"
        e.update(STRATUM_ALT_D3_FLEET=str(Path(paths["seed_server"]).parent),
                 STRATUM_ALT_MODULE_CORE=paths["core"],STRATUM_ALT_MODULE_BINARY=paths["package_assess"],
                 STRATUM_ALT_RUST_MODULE=paths["rust_probe"],STRATUM_ALT_GO_REPORT=paths["go_report"],
                 STRATUM_ALT_RUST_REPORT=paths["rust_report"],
                 STRATUM_ALT_MODULE_RUNTIMES=str(Path(paths["runtime"]).parent),
                 STRATUM_ALT_REPORT_MODULES="1",STRATUM_ALT_RC_MODULE_PACKAGE="1")
    return runner,e


def signal_runner_group(child,sig):
    try:os.killpg(child.pid,sig)
    except ProcessLookupError:pass


def wait_for_native_runner(child,timeout=1500,grace=10):
    try:return child.wait(timeout=timeout)
    except (subprocess.TimeoutExpired,KeyboardInterrupt):
        # The fixed runners use timeout --foreground, keeping all guest
        # processes inside this disposable group. The runner shell may exit
        # on TERM before its children do: always finish the group on a
        # cancelled run, not just when waiting for the leader times out.
        try:
            signal_runner_group(child,signal.SIGTERM)
            try:child.wait(timeout=grace)
            except (subprocess.TimeoutExpired,KeyboardInterrupt):pass
        finally:
            signal_runner_group(child,signal.SIGKILL)
            child.wait()
        return 124


def execute(repo,manifest,validated):
    require(os.getuid()!=0 and os.geteuid()==os.getuid(),"native lab host must be unprivileged")
    for command in ("bash","qemu-system-x86_64","debugfs","timeout","openssl","python3","jq"):
        require(shutil.which(command,path=CLEAN["PATH"]) is not None,"native lab host tool missing")
    available=next((int(line.split()[1])*1024 for line in Path("/proc/meminfo").read_text().splitlines()
                    if line.startswith("MemAvailable:")),0)
    needed=5*GIB if validated["profile"]=="signed-module" else 3*GIB
    require(available>=needed,"insufficient available native lab RAM")
    target=repo/"core/target"
    allocated=sum((repo/v["path"]).stat().st_blocks*512 for k,v in validated["artifacts"].items()
                  if k.startswith("seed_") or k=="service_seed")
    require(shutil.disk_usage(target).free>=allocated+GIB,"insufficient free space for disposable disk copies")
    lock=target/".candidate-native-lock"
    fd=os.open(lock,os.O_CREAT|os.O_RDWR|os.O_NOFOLLOW|os.O_CLOEXEC,0o600)
    with os.fdopen(fd,"rb+") as gate:
        info=os.fstat(gate.fileno())
        require(stat.S_ISREG(info.st_mode) and info.st_uid==os.getuid() and
                stat.S_IMODE(info.st_mode)==0o600 and info.st_nlink==1,"unsafe native lab lock")
        try:fcntl.flock(gate,fcntl.LOCK_EX|fcntl.LOCK_NB)
        except BlockingIOError:raise Refused("another candidate native lab is running") from None
        require(validate(repo,manifest)==validated,"candidate changed before execution")
        runner,e=runner_plan(repo,validated)
        child=subprocess.Popen(["bash",runner],cwd=repo,env=e,start_new_session=True)
        rc=wait_for_native_runner(child)
        require(validate(repo,manifest)==validated,"candidate or original seed changed after runner")
        require(rc==0,"native disposable QEMU runner failed")
    print(json.dumps({"commit":validated["commit"],"profile":validated["profile"],
                      "status":"native_runner_passed","native_acceptance":True,
                      "original_artifact_pins_unchanged":True},sort_keys=True))


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--manifest",required=True,type=Path)
    mode=parser.add_mutually_exclusive_group()
    mode.add_argument("--run-disposable-qemu",action="store_true",
                      help="explicit opt-in to the selected fixed native lab runner")
    mode.add_argument("--record-pins",action="store_true",help="record exact local file pins only")
    parser.add_argument("--profile",choices=PROFILES)
    parser.add_argument("--artifact",action="append",default=[],help="record pin: ROLE=core/target/relative/path")
    args=parser.parse_args()
    try:
        if args.record_pins:
            checked=record(REPO,args.manifest,args.profile,args.artifact)
        else:
            require(args.profile is None and not args.artifact,"profile/artifact arguments are for pin recording only")
            checked=validate(REPO,args.manifest)
        print(json.dumps(checked,sort_keys=True),flush=True)
        if args.run_disposable_qemu:execute(REPO,args.manifest,checked)
    except (Refused,OSError,subprocess.SubprocessError,ValueError,TypeError) as exc:
        print("candidate refused:",str(exc) if isinstance(exc,Refused) else "validation or native runner failed",
              file=sys.stderr)
        return 1
    return 0


if __name__=="__main__":sys.exit(main())
