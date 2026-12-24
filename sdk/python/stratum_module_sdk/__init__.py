"""Client-side JSON/stdin/stdout codecs for Stratum's local module protocol."""
from dataclasses import dataclass
from enum import Enum
import json
import re
from typing import BinaryIO, Optional

MESSAGE_LIMIT = 512
VERSION = 1
_ID = re.compile(r"[A-Za-z0-9_-]{1,64}")
_PACKAGE = re.compile(r"[A-Za-z0-9][A-Za-z0-9@._+\-]{0,127}")
_VERSION = re.compile(r"[A-Za-z0-9:._+~\-^]{1,128}")


class ProtocolError(ValueError):
    """Malformed, oversized or contradictory module message."""


def _pairs(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ProtocolError("duplicate JSON key")
        result[key] = value
    return result


def _reject_constant(_):
    raise ProtocolError("non-JSON numeric constant")


def _read(stream: BinaryIO, limit=MESSAGE_LIMIT):
    chunks = bytearray()
    while len(chunks) <= limit:
        chunk = stream.read(limit + 1 - len(chunks))
        if not chunk:
            break
        chunks.extend(chunk)
    if len(chunks) > limit:
        raise ProtocolError("module input exceeds size limit")
    try:
        return json.loads(chunks.decode("utf-8"), object_pairs_hook=_pairs,
                          parse_constant=_reject_constant)
    except (UnicodeError, json.JSONDecodeError, RecursionError) as error:
        raise ProtocolError("invalid JSON module input") from error


def _write(stream: BinaryIO, value):
    data = json.dumps(value, separators=(",", ":"), allow_nan=False, ensure_ascii=False).encode("utf-8") + b"\n"
    if len(data) > MESSAGE_LIMIT:
        raise ProtocolError("module output exceeds size limit")
    offset = 0
    while offset < len(data):
        written = stream.write(data[offset:])
        if not written:
            raise OSError("module output stream did not accept all bytes")
        offset += written
    stream.flush()


def _keys(value, *expected):
    if not isinstance(value, dict) or value.keys() != set(expected):
        raise ProtocolError("unexpected module message fields")


def _matches(pattern, value):
    return isinstance(value, str) and pattern.fullmatch(value) is not None


@dataclass(frozen=True)
class Ping:
    id: str

    def __post_init__(self):
        if not _matches(_ID, self.id) or self.id in ("os_release", "os-release"):
            raise ProtocolError("invalid or reserved module ID")


def read_ping(stream: BinaryIO, expected_id: Optional[str] = None) -> Ping:
    obj = _read(stream)
    _keys(obj, "id", "protocol", "schema", "payload")
    if (type(obj["protocol"]) is not int or obj["protocol"] != VERSION
            or obj["schema"] != "ping" or obj["payload"] != "ping"):
        raise ProtocolError("expected a protocol 1 ping")
    reply = Ping(obj["id"])
    if expected_id is not None and reply.id != expected_id:
        raise ProtocolError("unexpected module ID")
    return reply


def write_pong(stream: BinaryIO, ping: Ping):
    _write(stream, {"id": ping.id, "protocol": VERSION, "schema": "ping", "payload": "pong"})


class Verdict(Enum):
    MATCH = "match"
    MISMATCH = "mismatch"
    MISSING = "missing"
    QUERY_ERROR = "query_error"


@dataclass(frozen=True)
class Observation:
    state: str
    version: Optional[str] = None

    def __post_init__(self):
        if self.state == "installed" and _matches(_VERSION, self.version):
            return
        if self.state in ("missing", "query_error") and self.version is None:
            return
        raise ProtocolError("invalid package observation")


@dataclass(frozen=True)
class Assessment:
    package: str
    desired_version: str
    observation: Observation

    def __post_init__(self):
        if (not _matches(_PACKAGE, self.package)
                or not _matches(_VERSION, self.desired_version)
                or not isinstance(self.observation, Observation)):
            raise ProtocolError("invalid package assessment fields")

    def expected_verdict(self) -> Verdict:
        if self.observation.state == "installed":
            return Verdict.MATCH if self.observation.version == self.desired_version else Verdict.MISMATCH
        return Verdict(self.observation.state)


def read_assessment(stream: BinaryIO) -> Assessment:
    obj = _read(stream)
    _keys(obj, "package", "desired_version", "observation")
    observation = obj["observation"]
    if isinstance(observation, dict) and observation.get("state") == "installed":
        _keys(observation, "state", "version")
    else:
        _keys(observation, "state")
    return Assessment(obj["package"], obj["desired_version"], Observation(**observation))


def write_verdict(stream: BinaryIO, assessment: Assessment, verdict: Optional[Verdict] = None):
    expected = assessment.expected_verdict()
    if verdict is not None and verdict is not expected:
        raise ProtocolError("verdict contradicts host observation")
    _write(stream, expected.value)


def read_verdict(stream: BinaryIO, assessment: Optional[Assessment] = None) -> Verdict:
    """Decode a module reply and optionally verify it against its host input."""
    try:
        reply = Verdict(_read(stream))
    except ValueError as error:
        raise ProtocolError("invalid package verdict") from error
    if assessment is not None and reply is not assessment.expected_verdict():
        raise ProtocolError("verdict contradicts host observation")
    return reply


@dataclass(frozen=True)
class OsRelease:
    """Legacy OS metadata supplied by the agent, not an RPM observation."""
    id: str
    version_id: Optional[str] = None

    def __post_init__(self):
        for value in (self.id, self.version_id):
            if value is not None:
                if not isinstance(value, str):
                    raise ProtocolError("invalid OS release field")
                try:
                    value.encode("utf-8")
                except UnicodeError as error:
                    raise ProtocolError("invalid OS release Unicode") from error
        if not isinstance(self.id, str):
            raise ProtocolError("invalid OS release ID")


def read_os_release(stream: BinaryIO) -> OsRelease:
    obj = _read(stream)
    if not isinstance(obj, dict) or "id" not in obj or set(obj) - {"id", "version_id"}:
        raise ProtocolError("invalid OS release observation")
    return OsRelease(**obj)


def write_os_release(stream: BinaryIO, observation: OsRelease):
    _write(stream, {"id": observation.id, "version_id": observation.version_id})


READ_REPORT_SCHEMA = "read_report"
READ_REPORT_REQUEST_LIMIT = 4096
_REPORT_NAME = re.compile(r"[A-Za-z0-9._-]{1,32}")
_REPORT_OS = re.compile(r"[A-Za-z0-9._-]{1,64}")
_REPORT_SERVICE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.@-]{0,119}\.service")
_REPORT_SERVICE_STATES = ("active", "inactive", "failed", "missing", "unknown", "query_error")

def _bounded_text(s, limit):
    if not isinstance(s, str) or any(ord(c) < 32 or 127 <= ord(c) <= 159 for c in s):
        return False
    try:
        return 1 <= len(s.encode("utf-8")) <= limit
    except UnicodeError:
        return False

def _integer(n, minimum, maximum):
    return type(n) is int and minimum <= n <= maximum

def _report_header(obj, expected_id):
    Ping(expected_id)
    if obj.get("id") != expected_id or type(obj.get("protocol")) is not int or obj["protocol"] != 1 or obj.get("schema") != READ_REPORT_SCHEMA:
        raise ProtocolError("unexpected report header")

def read_report_request(stream: BinaryIO, expected_id: str):
    obj = _read(stream, READ_REPORT_REQUEST_LIMIT)
    fields = ("id", "protocol", "schema", "inventory", "os_release", "packages")
    if isinstance(obj, dict) and "services" in obj:
        _keys(obj, *fields, "services")
        services = obj["services"]
        if not isinstance(services, list) or not 1 <= len(services) <= 4:
            raise ProtocolError("invalid service observation count")
    else:
        _keys(obj, *fields)
        services = []
    _report_header(obj, expected_id)
    inventory, os_release, packages = obj["inventory"], obj["os_release"], obj["packages"]
    if not isinstance(packages, list) or len(packages) > 4 or (inventory is None and os_release is None and not packages and not services):
        raise ProtocolError("empty or excessive report observations")
    if inventory is not None:
        _keys(inventory, "architecture", "logical_cpus", "ram_bytes", "root_total_bytes", "root_available_bytes")
        if (not _matches(_REPORT_NAME, inventory["architecture"]) or not _integer(inventory["logical_cpus"], 1, 4096)
                or not _integer(inventory["ram_bytes"], 1, 2**64-1) or not _integer(inventory["root_total_bytes"], 1, 2**64-1)
                or not _integer(inventory["root_available_bytes"], 0, inventory["root_total_bytes"])):
            raise ProtocolError("invalid inventory observation")
    if os_release is not None:
        _keys(os_release, "id", "version_id")
        if not _matches(_REPORT_OS, os_release["id"]) or (os_release["version_id"] is not None and not _matches(_VERSION, os_release["version_id"])):
            raise ProtocolError("invalid OS observation")
    names = set()
    for package in packages:
        _keys(package, "name", "state", "version")
        if not _matches(_PACKAGE, package["name"]) or package["name"] in names:
            raise ProtocolError("invalid or repeated package name")
        Observation(package["state"], package["version"])
        names.add(package["name"])
    names = set()
    for service in services:
        _keys(service, "name", "state")
        name = service["name"]
        if (not _matches(_REPORT_SERVICE, name) or ".." in name
                or name in names or service["state"] not in _REPORT_SERVICE_STATES):
            raise ProtocolError("invalid or repeated service observation")
        names.add(name)
    return obj

def _validate_report_response(obj, expected_id):
    _keys(obj, "id", "protocol", "schema", "status", "summary", "metrics", "labels")
    _report_header(obj, expected_id)
    if obj["status"] not in ("ok", "warning", "critical") or not _bounded_text(obj["summary"], 128):
        raise ProtocolError("invalid report status or summary")
    metrics, labels = obj["metrics"], obj["labels"]
    if not isinstance(metrics, list) or len(metrics) > 8 or not isinstance(labels, list) or len(labels) > 4:
        raise ProtocolError("too many report fields")
    names = set()
    for item in metrics + labels:
        _keys(item, "name", "value")
        if not _matches(_REPORT_NAME, item["name"]) or item["name"] in names:
            raise ProtocolError("invalid or repeated report field")
        names.add(item["name"])
    if any(not _integer(m["value"], -(2**63), 2**63-1) for m in metrics) or any(not _bounded_text(l["value"], 64) for l in labels):
        raise ProtocolError("invalid report metric or label")
    return obj

def read_report_response(stream: BinaryIO, expected_id: str):
    return _validate_report_response(_read(stream), expected_id)

def write_report(stream: BinaryIO, request, status: str, summary: str, metrics=(), labels=()):
    obj = dict(id=request["id"], protocol=1, schema=READ_REPORT_SCHEMA, status=status,
               summary=summary, metrics=list(metrics), labels=list(labels))
    _validate_report_response(obj, request["id"])
    _write(stream, obj)
