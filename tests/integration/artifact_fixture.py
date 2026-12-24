"""Shared disposable pinned HTTPS/SQLite managed-artifact stand."""
import json
import os
from pathlib import Path
import secrets
import socket
import subprocess
import time

from api_fixture import ContractClient, tls_fixture

REPO = Path(__file__).resolve().parents[2]
API = REPO / "docs/public/api"
ADMIN = json.loads((API / "admin-draft.openapi.json").read_text())
MODULES = json.loads((API / "modules-draft.openapi.json").read_text())
CLEAN_ENV = {key: value for key, value in os.environ.items()
             if not key.startswith("STRATUM_")}


class Stand:
    def __init__(self, work, publisher, binary):
        self.work = work
        self.binary = binary
        tls_fixture(work)
        admin = secrets.token_hex(32)
        self.agent_token = secrets.token_hex(32)
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))
            port = sock.getsockname()[1]
        url = f"https://127.0.0.1:{port}"
        self.admin = ContractClient(url, str(work / "ca.pem"), admin, ADMIN)
        self.modules = ContractClient(url, str(work / "ca.pem"), admin, MODULES)
        self.env = {
            **CLEAN_ENV, "STRATUM_CORE_ADMIN_TOKEN": admin, "STRATUM_CORE_BACKEND": "sqlite",
            "STRATUM_CORE_DB": str(work / "server.sqlite"),
            "STRATUM_CORE_BIND": f"127.0.0.1:{port}",
            "STRATUM_CORE_TLS_CERT": str(work / "server.pem"),
            "STRATUM_CORE_TLS_KEY": str(work / "server.key"),
            "STRATUM_CORE_MODULE_CATALOG_DIR": str(work / "catalog"),
            "STRATUM_CORE_MODULE_PUBLISHER": "lab",
            "STRATUM_CORE_MODULE_PUBLISHER_KEY": publisher,
        }
        (work / "installed").mkdir(mode=0o700)
        self.agent_env = {
            **CLEAN_ENV, "STRATUM_CORE_URL": url, "STRATUM_CORE_CA_CERT": str(work / "ca.pem"),
            "STRATUM_CORE_AGENT_TOKEN": self.agent_token,
            "STRATUM_CORE_AGENT_DB": str(work / "agent.sqlite"),
            "STRATUM_CORE_INVENTORY_GRANT": "inventory.read",
            "STRATUM_MANAGED_MODULE_DIR": str(work / "installed"),
            "STRATUM_MODULE_PUBLISHER": "lab", "STRATUM_MODULE_PUBLISHER_KEY": publisher,
            "STRATUM_CORE_MODULE_INSTALL_GRANT": "module.install",
            "STRATUM_CORE_MODULE_INSTALL_ALLOWLIST": "probe",
        }
        self.process = None

    def config(self, limit=None):
        env = dict(self.env)
        if limit is not None:
            env["STRATUM_CORE_ARTIFACT_MAX_IN_FLIGHT"] = limit
        return env

    def start(self, limit=None):
        assert self.process is None
        with (self.work / "server.log").open("ab") as log:
            self.process = subprocess.Popen([self.binary, "server"], env=self.config(limit),
                                            stdout=log, stderr=log)
        for _ in range(100):
            if self.process.poll() is not None:
                raise RuntimeError("fixture server exited")
            try:
                self.admin.request("GET", "/v1/groups", 200)
                return
            except OSError:
                time.sleep(0.1)
        raise RuntimeError("fixture server readiness deadline exceeded")

    def stop(self):
        if self.process is None:
            return
        self.process.terminate()
        try:
            self.process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            self.process.kill()
            self.process.wait()
        self.process = None

    def refused_start(self, limit, expected):
        assert self.process is None
        result = subprocess.run([self.binary, "server"], env=self.config(limit),
                                capture_output=True, timeout=10)
        assert result.returncode != 0 and expected in result.stderr.decode(errors="replace")

    def agent_once(self):
        subprocess.run([self.binary, "agent-once"], env=self.agent_env,
                       capture_output=True, check=True, timeout=15)
