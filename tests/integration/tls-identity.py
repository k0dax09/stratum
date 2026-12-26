#!/usr/bin/env python3
"""Stock server TLS key/leaf preflight on a disposable loopback fixture."""

import argparse
import json
import os
from pathlib import Path
import secrets
import socket
import ssl
import subprocess
import tempfile
import time
import urllib.error
import urllib.request

KEY_TYPES = {
    "rsa": ["-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048"],
    "p256": ["-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256"],
    "p384": ["-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-384"],
    "ed25519": ["-algorithm", "ED25519"],
}
CLEAN_ENV = {k: v for k, v in os.environ.items() if not k.startswith("STRATUM_")}


def openssl(work, *args):
    subprocess.run(["openssl", *args], cwd=work, check=True,
                   stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, timeout=20)


def create_leaf(work, label, algorithm):
    openssl(work, "genpkey", *algorithm, "-out", f"{label}.key")
    openssl(work, "genpkey", *algorithm, "-out", f"{label}-other.key")
    openssl(work, "req", "-new", "-key", f"{label}.key", "-out", f"{label}.csr",
            "-subj", "/CN=localhost", "-addext", "subjectAltName=IP:127.0.0.1")
    openssl(work, "x509", "-req", "-in", f"{label}.csr", "-CA", "ca.pem",
            "-CAkey", "ca.key", "-CAcreateserial", "-days", "1",
            "-copy_extensions", "copy", "-out", f"{label}.pem")
    leaf = (work / f"{label}.pem").read_bytes()
    ca = (work / "ca.pem").read_bytes()
    (work / f"{label}-chain.pem").write_bytes(leaf + ca)
    (work / f"{label}-wrong-order.pem").write_bytes(ca + leaf)


def stop(process):
    if process.poll() is None:
        process.terminate()
        try:
            process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait(timeout=5)


def launch(binary, work, case, cert, key):
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    db = work / f"{case}.sqlite"
    token = secrets.token_hex(32)
    env = {
        **CLEAN_ENV, "STRATUM_CORE_BIND": f"127.0.0.1:{port}",
        "STRATUM_CORE_ADMIN_TOKEN": token, "STRATUM_CORE_BACKEND": "sqlite",
        "STRATUM_CORE_DB": str(db), "STRATUM_CORE_TLS_CERT": str(cert),
        "STRATUM_CORE_TLS_KEY": str(key),
    }
    process = subprocess.Popen([str(binary), "server"], cwd=work, env=env,
                               stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
    return process, db, token, port


def valid_pair(binary, work, label):
    process, db, token, port = launch(binary, work, f"{label}-valid",
                                     work / f"{label}-chain.pem", work / f"{label}.key")
    try:
        context = ssl.create_default_context(cafile=str(work / "ca.pem"))
        client = urllib.request.build_opener(urllib.request.ProxyHandler({}),
                                              urllib.request.HTTPSHandler(context=context))
        request = urllib.request.Request(f"https://127.0.0.1:{port}/v1/groups",
                                         headers={"Authorization": "Bearer " + token})
        deadline = time.monotonic() + 12
        while time.monotonic() < deadline:
            if process.poll() is not None:
                raise AssertionError(f"{label}: valid TLS configuration exited {process.returncode}")
            try:
                with client.open(request, timeout=2) as result:
                    assert result.code == 200 and json.load(result) == []
                assert db.is_file(), f"{label}: server DB was not opened for valid pair"
                print(f"PASS {label} matching leaf/key, pinned HTTPS and authenticated API", flush=True)
                if label == "rsa-boundary":
                    # Exercise the stock client with a valid exact-limit CA
                    # reached through an ordinary configured symlink.
                    agent_token = secrets.token_hex(32)
                    for path, body in (("groups", {"id": "lab"}),
                                       ("devices", {"id": "pc", "group": "lab", "token": agent_token})):
                        creation = urllib.request.Request(
                            f"https://127.0.0.1:{port}/v1/{path}",
                            data=json.dumps(body).encode(),
                            headers={"Authorization": "Bearer " + token, "Content-Type": "application/json"},
                            method="POST")
                        with client.open(creation, timeout=2) as result:
                            assert result.code == 201
                    agent_db = work / "boundary-agent.sqlite"
                    env = {**CLEAN_ENV, "STRATUM_CORE_URL": f"https://127.0.0.1:{port}",
                           "STRATUM_CORE_AGENT_TOKEN": agent_token, "STRATUM_CORE_AGENT_DB": str(agent_db),
                           "STRATUM_CORE_CA_CERT": str(work / "ca-boundary-link.pem")}
                    result = subprocess.run([str(binary), "agent-once"], cwd=work, env=env,
                                            capture_output=True, timeout=5)
                    assert result.returncode == 0, result.stderr.decode(errors="replace")
                    assert not agent_db.exists(), "idle claim should not create an agent DB"
                    print("PASS stock agent pinned TLS with exact-limit CA symlink", flush=True)
                return
            except urllib.error.URLError as error:
                if isinstance(error.reason, ssl.SSLError):
                    raise
                time.sleep(0.1)
        raise AssertionError(f"{label}: valid TLS server never became ready")
    finally:
        stop(process)
        process.stderr.close()


def rejected_pair(binary, work, case, cert, key, expected):
    process, db, _, _ = launch(binary, work, case, cert, key)
    try:
        try:
            _, stderr = process.communicate(timeout=3)
        except subprocess.TimeoutExpired:
            return (f"{case}: invalid TLS configuration stayed running; "
                    f"synthetic DB created={db.exists()}")
        if process.returncode == 0 or db.exists():
            return f"{case}: invalid TLS accepted or DB touched, exit={process.returncode}"
        if expected not in stderr.decode(errors="replace"):
            return f"{case}: unexpected failure rather than TLS preflight error"
        print(f"PASS {case} rejected before DB creation", flush=True)
        return None
    finally:
        stop(process)
        process.stderr.close()


def rejected_client_ca(binary, work, case, ca, expected):
    # Reserve a local non-listening port. An invalid CA must fail before any
    # HTTP request rather than falling through to a connection attempt.
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
        db = work / f"{case}.sqlite"
        env = {**CLEAN_ENV, "STRATUM_CORE_URL": f"https://127.0.0.1:{port}",
               "STRATUM_CORE_AGENT_DB": str(db), "STRATUM_CORE_AGENT_TOKEN": secrets.token_hex(32),
               "STRATUM_CORE_CA_CERT": str(ca)}
        try:
            result = subprocess.run([str(binary), "agent-once"], cwd=work, env=env,
                                    capture_output=True, timeout=3)
        except subprocess.TimeoutExpired:
            return f"{case}: invalid CA blocked the client"
        if result.returncode == 0 or db.exists() or expected not in result.stderr.decode(errors="replace"):
            return f"{case}: invalid CA accepted or unexpected failure"
        print(f"PASS {case} rejected before agent connection", flush=True)
        return None


def scenario(binary, work):
    openssl(work, "req", "-x509", "-newkey", "rsa:2048", "-nodes",
            "-keyout", "ca.key", "-out", "ca.pem", "-days", "1",
            "-subj", "/CN=Disposable TLS identity CA",
            "-addext", "basicConstraints=critical,CA:TRUE",
            "-addext", "keyUsage=critical,keyCertSign")
    for label, algorithm in KEY_TYPES.items():
        create_leaf(work, label, algorithm)
        valid_pair(binary, work, label)
    errors = []
    for label in KEY_TYPES:
        error = rejected_pair(binary, work, f"{label}-mismatch", work / f"{label}-chain.pem",
                              work / f"{label}-other.key", "TLS private key does not match leaf certificate")
        if error:
            errors.append(error)
    error = rejected_pair(binary, work, "ca-first", work / "rsa-wrong-order.pem",
                          work / "rsa.key", "TLS private key does not match leaf certificate")
    if error:
        errors.append(error)
    (work / "invalid.key").write_text("not a private key", encoding="utf-8")
    error = rejected_pair(binary, work, "invalid-key", work / "rsa-chain.pem",
                          work / "invalid.key", "exactly one unencrypted PEM private key")
    if error:
        errors.append(error)
    limit = 1024 * 1024
    for name, original in (("large-chain.pem", "rsa-chain.pem"),
                           ("large-key.pem", "rsa.key"),
                           ("large-ca.pem", "ca.pem")):
        data = (work / original).read_bytes()
        (work / name).write_bytes(data + b"\n" * (limit + 1 - len(data)))
    for name, original in (("boundary-chain.pem", "rsa-chain.pem"), ("rsa-boundary.key", "rsa.key"),
                           ("ca-boundary.pem", "ca.pem")):
        data = (work / original).read_bytes()
        (work / name).write_bytes(data + b"\n" * (limit - len(data)))
    (work / "rsa-boundary-chain.pem").symlink_to("boundary-chain.pem")
    (work / "ca-boundary-link.pem").symlink_to("ca-boundary.pem")
    valid_pair(binary, work, "rsa-boundary")
    fifo = work / "not-regular.pem"
    os.mkfifo(fifo, 0o600)
    for case, cert, key, expected in (
        ("oversized-chain", work / "large-chain.pem", work / "rsa.key", "TLS PEM file exceeds size limit"),
        ("oversized-key", work / "rsa-chain.pem", work / "large-key.pem", "TLS PEM file exceeds size limit"),
        ("fifo-chain", fifo, work / "rsa.key", "TLS PEM file must be a regular file"),
        ("fifo-key", work / "rsa-chain.pem", fifo, "TLS PEM file must be a regular file"),
    ):
        error = rejected_pair(binary, work, case, cert, key, expected)
        if error:
            errors.append(error)
    for case, ca, expected in (
        ("oversized-ca", work / "large-ca.pem", "TLS PEM file exceeds size limit"),
        ("fifo-ca", fifo, "TLS PEM file must be a regular file"),
    ):
        error = rejected_client_ca(binary, work, case, ca, expected)
        if error:
            errors.append(error)
    if errors:
        raise AssertionError("\n".join(errors))
    print("PASS four supported key algorithms, exact-size symlink and bounded TLS/CA files", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", type=Path,
                        default=Path(__file__).resolve().parents[2] / "core/target/debug/stratum-core")
    args = parser.parse_args()
    binary = args.binary.resolve(strict=True)
    with tempfile.TemporaryDirectory(prefix="stratum-tls-identity-") as directory:
        scenario(binary, Path(directory))


if __name__ == "__main__":
    main()
