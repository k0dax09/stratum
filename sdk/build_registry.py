#!/usr/bin/env python3
"""Build a signed static registry V1 tree offline; never publish or enroll trust."""
import argparse
import base64
import contextlib
import ctypes
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import stat
import subprocess
import tempfile
import time
import tomllib

import pack_release
from staging import _DIRECTORY, _FILE, _component, _open_path, _same_entry
from stratum_module import read_regular, card_metadata

DOMAIN = b"STRATUM-MODULE-REGISTRY-V1\0"
MAX_INDEX = 1024 * 1024
MAX_ENTRIES = 500
MAX_SEQUENCE = (1 << 53) - 1
MAX_LIFETIME = 7 * 24 * 60 * 60
MAX_MANIFEST = 1024 * 1024
RELEASE_FIELDS = {"id","version","protocol","schema","platform","publisher","author",
                  "license","permissions","size","sha256"}


def canonical_json(value):
    return json.dumps(value, ensure_ascii=False, separators=(",", ":")).encode("utf-8")


def unique_object(pairs):
    result = {}
    for key,value in pairs:
        if key in result:
            raise ValueError("duplicate JSON field")
        result[key] = value
    return result


def valid_key(value):
    return isinstance(value,str) and re.fullmatch(r"[0-9a-f]{64}",value) and value != "0"*64


def valid_id(value):
    return isinstance(value,str) and pack_release.ID.fullmatch(value) is not None


def verify_fresh(config):
    generated,expires = config["generated_at"],config["expires_at"]
    now = int(time.time())
    if (type(generated) is not int or type(expires) is not int
            or not 0 < generated <= now < expires
            or expires-generated > MAX_LIFETIME):
        raise ValueError("registry index must be fresh, with lifetime at most seven days")


def load_manifest(path):
    config = tomllib.loads(read_regular(path,MAX_MANIFEST).decode("utf-8"))
    fields = {"registry_id","sequence","generated_at","expires_at","publishers","releases"}
    if set(config) != fields or not valid_id(config["registry_id"]):
        raise ValueError("invalid registry manifest fields or registry ID")
    sequence = config["sequence"]
    if type(sequence) is not int or not 1 <= sequence <= MAX_SEQUENCE:
        raise ValueError("registry sequence outside exact V1 integer range")
    verify_fresh(config)
    publishers = config["publishers"]
    if (not isinstance(publishers,dict) or len(publishers) > MAX_ENTRIES
            or any(not valid_id(name) or not valid_key(key) for name,key in publishers.items())
            or len(set(publishers.values())) != len(publishers)):
        raise ValueError("invalid or duplicate maintainer publisher key allowlist")
    releases = config["releases"]
    if not isinstance(releases,list) or len(releases) > MAX_ENTRIES:
        raise ValueError("registry supports at most 500 release entries")
    for entry in releases:
        if (not isinstance(entry,dict) or "package" not in entry
                or set(entry) - {"package","card","package_sha256"}
                or any(not isinstance(v,str) or not v or "\0" in v for v in entry.values())):
            raise ValueError("each release requires a package path and optional card path/review pin")
        if "package_sha256" in entry and not re.fullmatch(r"[0-9a-f]{64}",entry["package_sha256"]):
            raise ValueError("package review pin must be a lowercase SHA-256")
    return config


def openssl(*args):
    try:
        result = subprocess.run(["openssl",*map(str,args)],stdin=subprocess.DEVNULL,
                                capture_output=True,timeout=15)
    except subprocess.TimeoutExpired:
        raise ValueError("Ed25519 operation timed out") from None
    if result.returncode != 0:
        raise ValueError("Ed25519 signing or verification failed")
    return result.stdout


def verify_signature(public_key, message, signature):
    with tempfile.TemporaryDirectory(prefix="stratum-registry-verify-") as directory:
        base = Path(directory)
        (base/"public.der").write_bytes(pack_release.ED25519_SPKI + bytes.fromhex(public_key))
        (base/"message").write_bytes(message)
        (base/"signature").write_bytes(signature)
        openssl("pkeyutl","-verify","-rawin","-pubin","-keyform","DER",
                "-inkey",base/"public.der","-in",base/"message","-sigfile",base/"signature")


def registry_key(path, manifest, output):
    path = path.absolute()
    parent = _open_path(path.parent,create=False)
    try:
        info = os.stat(path.name,dir_fd=parent,follow_symlinks=False)
        if not stat.S_ISREG(info.st_mode):
            raise ValueError("registry key must be a regular file")
    finally:
        os.close(parent)
    key = path.resolve(strict=True)
    if (key.is_relative_to(manifest.parent.resolve(strict=True))
            or key.is_relative_to(output.resolve(strict=False))):
        raise ValueError("registry private key must remain outside the input project and output")
    der = openssl("pkey","-in",key,"-pubout","-outform","DER")
    if len(der) != 44 or not der.startswith(pack_release.ED25519_SPKI):
        raise ValueError("registry key must be Ed25519")
    public = der[len(pack_release.ED25519_SPKI):].hex()
    if not valid_key(public):
        raise ValueError("invalid registry public key")
    return key,public


def package_entry(path, core, publishers):
    if path.suffix != ".stratummod":
        raise ValueError("expected .stratummod package")
    raw = read_regular(path,pack_release.MAX_PACKAGE)
    # The native validator independently checks the package shape, canonical
    # base64, exact digest/size and runtime artifact. Use only the captured
    # bytes if the validated stream agrees exactly; never re-open for output.
    try:
        result = subprocess.run([core,"module-package-envelope",path],stdin=subprocess.DEVNULL,
                                capture_output=True,timeout=15,
                                env={k:v for k,v in os.environ.items() if not k.startswith("STRATUM_")})
    except subprocess.TimeoutExpired:
        raise ValueError("native module package validator timed out") from None
    if result.returncode != 0 or result.stdout != raw:
        raise ValueError("native module package validator rejected or bytes changed")
    packet = json.loads(raw,object_pairs_hook=unique_object)
    if set(packet) != {"signed_release","artifact_base64"}:
        raise ValueError("invalid package envelope")
    signed = packet["signed_release"]
    if set(signed) != {"release","signature"} or set(signed["release"]) != RELEASE_FIELDS:
        raise ValueError("invalid signed release fields")
    release = signed["release"]
    signature = signed["signature"]
    if not isinstance(signature,str) or not re.fullmatch(r"[0-9a-f]{128}",signature):
        raise ValueError("invalid publisher signature encoding")
    publisher = release["publisher"]
    key = publishers.get(publisher)
    if key is None:
        raise ValueError("publisher is not in maintainer allowlist")
    artifact = base64.b64decode(packet["artifact_base64"],validate=True)
    if base64.b64encode(artifact).decode("ascii") != packet["artifact_base64"]:
        raise ValueError("noncanonical artifact encoding")
    # Reconstruct the publisher's signed metadata in the V1 canonical order;
    # JSON object order in the submitted file is not the signing encoding.
    canonical = pack_release.metadata(id=release["id"],version_id=release["version"],
        schema=release["schema"],publisher=publisher,author=release["author"],
        license_id=release["license"],data=artifact,platform=release["platform"],
        permissions=release["permissions"])
    if canonical != release:
        raise ValueError("package metadata does not match exact artifact")
    verify_signature(key,pack_release.canonical(canonical),bytes.fromhex(signature))
    entry = {name:release[name] for name in ("id","version","publisher")}
    entry.update(package_sha256=hashlib.sha256(raw).hexdigest(),package_size=len(raw),
                 artifact_sha256=release["sha256"])
    return entry,raw


def rename_noreplace(parent, source, destination):
    """Linux atomic directory publication: no replacement, even under a race."""
    libc = ctypes.CDLL(None,use_errno=True)
    rename = getattr(libc,"renameat2",None)
    if rename is None:
        raise OSError("atomic no-replace directory publication unavailable")
    rename.argtypes = (ctypes.c_int,ctypes.c_char_p,ctypes.c_int,ctypes.c_char_p,ctypes.c_uint)
    rename.restype = ctypes.c_int
    if rename(parent,os.fsencode(source),parent,os.fsencode(destination),1) != 0:
        raise OSError(ctypes.get_errno(),"cannot publish new registry directory without replacement")


@contextlib.contextmanager
def stage_tree(output):
    output = output.absolute()
    _component(output.name)
    parent = _open_path(output.parent,create=False)
    stage_name = ".stratum-registry-build-" + secrets.token_hex(16)
    stage = packages = None
    created = []
    published = False
    try:
        # Early failure for occupied output names; renameat2 enforces the
        # same no-replace invariant again at the atomic publication boundary.
        try:
            os.stat(output.name,dir_fd=parent,follow_symlinks=False)
        except FileNotFoundError:
            pass
        else:
            raise FileExistsError("registry output already exists")
        os.mkdir(stage_name,mode=0o700,dir_fd=parent)
        stage = os.open(stage_name,_DIRECTORY,dir_fd=parent)
        os.fchmod(stage,0o700)
        os.mkdir("packages",mode=0o700,dir_fd=stage)
        packages = os.open("packages",_DIRECTORY,dir_fd=stage)

        def write(name, data, *, package=False):
            _component(name)
            directory = packages if package else stage
            fd = os.open(name,_FILE,0o644,dir_fd=directory)
            with os.fdopen(fd,"wb") as stream:
                identity = os.fstat(stream.fileno())
                created.append((directory,name,identity))
                os.fchmod(stream.fileno(),0o644)
                stream.write(data)
                stream.flush()
                os.fsync(stream.fileno())

        yield write
        os.fchmod(packages,0o755)
        os.fsync(packages)
        os.fchmod(stage,0o755)
        os.fsync(stage)
        if not _same_entry(parent,stage_name,os.fstat(stage)):
            raise ValueError("registry staging directory changed")
        rename_noreplace(parent,stage_name,output.name)
        published = True
        try:
            os.fsync(parent)
        except OSError:
            raise OSError("registry tree was published locally; durability uncertain, inspect before retry") from None
    finally:
        try:
            if not published:
                for directory,name,identity in reversed(created):
                    if _same_entry(directory,name,identity):
                        with contextlib.suppress(OSError):
                            os.unlink(name,dir_fd=directory)
                if packages is not None and _same_entry(stage,"packages",os.fstat(packages)):
                    with contextlib.suppress(OSError):
                        os.rmdir("packages",dir_fd=stage)
                if stage is not None and _same_entry(parent,stage_name,os.fstat(stage)):
                    with contextlib.suppress(OSError):
                        os.rmdir(stage_name,dir_fd=parent)
        finally:
            if packages is not None:
                os.close(packages)
            if stage is not None:
                os.close(stage)
            os.close(parent)


def build(args):
    manifest = args.manifest.absolute()
    output = args.output.absolute()
    config = load_manifest(manifest)
    key,public = registry_key(args.key,manifest,output)
    if public in config["publishers"].values():
        raise ValueError("registry signing key must be distinct from every publisher key")
    entries = []
    pairs = set()
    with stage_tree(output) as write:
        for item in config["releases"]:
            entry,raw = package_entry(manifest.parent/item["package"],args.core_bin,config["publishers"])
            # An optional maintainer review pin binds admission to the bytes
            # previously reviewed, not merely to any valid publisher signature.
            if "package_sha256" in item and entry["package_sha256"] != item["package_sha256"]:
                raise ValueError("package SHA-256 does not match review pin")
            pair = entry["id"],entry["version"]
            if pair in pairs:
                raise ValueError("duplicate module ID/version")
            pairs.add(pair)
            if "card" in item:
                entry.update(card_metadata(manifest.parent/item["card"]))
            write(entry["package_sha256"]+".stratummod",raw,package=True)
            entries.append(entry)
        # Deterministic entry ordering independently of submission order.
        entries.sort(key=lambda entry:(entry["id"],entry["version"]))
        payload = canonical_json({"schema":1,"registry_id":config["registry_id"],"sequence":config["sequence"],
                                  "generated_at":config["generated_at"],"expires_at":config["expires_at"],"releases":entries})
        if len(payload) > MAX_INDEX:
            raise ValueError("registry index payload exceeds limit")
        with tempfile.TemporaryDirectory(prefix="stratum-registry-sign-") as directory:
            message = Path(directory)/"message"
            message.write_bytes(DOMAIN+payload)
            signature = openssl("pkeyutl","-sign","-rawin","-inkey",key,"-in",message)
        if len(signature) != 64:
            raise ValueError("invalid registry Ed25519 signature size")
        verify_signature(public,DOMAIN+payload,signature)
        envelope = canonical_json({"payload_base64":base64.b64encode(payload).decode("ascii"),
                                   "signature":signature.hex()})+b"\n"
        if len(envelope) > MAX_INDEX:
            raise ValueError("registry index envelope exceeds 1 MiB")
        verify_fresh(config)
        write("index-v1.json",envelope)
    return {"status":"built_not_published","directory":str(output),"registry_id":config["registry_id"],
            "sequence":config["sequence"],"releases":len(entries),"registry_public_key":public}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--manifest",required=True,type=Path)
    parser.add_argument("--key",required=True,type=Path,help="existing private Ed25519 registry key outside input project and output")
    parser.add_argument("--output",required=True,type=Path,help="new directory under existing real parent")
    parser.add_argument("--core-bin",type=Path,default=Path(os.environ.get("STRATUM_CORE_BIN","stratum-core")),
                        help="matching stock stratum-core verifier (default PATH or STRATUM_CORE_BIN)")
    args = parser.parse_args()
    try:
        receipt = build(args)
    except (OSError,ValueError,subprocess.SubprocessError,KeyboardInterrupt) as error:
        parser.exit(1,f"build-registry: {error}\n")
    print(json.dumps(receipt,ensure_ascii=False))


if __name__ == "__main__":
    main()
