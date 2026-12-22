import io
import json
from pathlib import Path
import unittest

from stratum_module_sdk import (Observation, ProtocolError, Verdict, read_assessment,
                                read_ping, read_verdict, write_pong, write_verdict, read_os_release, write_os_release)


def payload(data):
    return io.BytesIO(json.dumps(data).encode())


class ContractTests(unittest.TestCase):
    def test_ping_reply(self):
        ping = read_ping(payload(dict(id="demo", protocol=1, schema="ping", payload="ping")))
        out = io.BytesIO()
        write_pong(out, ping)
        self.assertEqual(out.getvalue(), b'{"id":"demo","protocol":1,"schema":"ping","payload":"pong"}\n')

    def test_ping_rejects_unexpected_fields_version_and_message(self):
        valid = dict(id="demo", protocol=1, schema="ping", payload="ping")
        for changes in (dict(protocol=True), dict(protocol=1.0), dict(protocol=2),
                        dict(payload="pong"), dict(schema="package_assess"), dict(extra=1),
                        dict(id="../demo"), dict(id="os_release")):
            with self.subTest(changes=changes), self.assertRaises(ProtocolError):
                read_ping(payload(dict(valid, **changes)))

    def test_limit_counts_whitespace_and_bytes(self):
        wire = b'{"id":"demo","protocol":1,"schema":"ping","payload":"ping"}'
        read_ping(io.BytesIO(wire.ljust(512, b" ")))
        with self.assertRaises(ProtocolError):
            read_ping(io.BytesIO(wire.ljust(513, b" ")))

    def test_strict_parser(self):
        for raw in (b'\xff', b'[]', b'{', b'{} {}', b'{"id":"a","id":"b"}',
                    b'{"protocol":NaN}', b'\xef\xbb\xbf{}'):
            with self.subTest(raw=raw), self.assertRaises(ProtocolError):
                read_ping(io.BytesIO(raw))

    def test_four_package_outcomes(self):
        for observation, result in (
            (dict(state="installed", version="1:2.0-alt1"), Verdict.MATCH),
            (dict(state="installed", version="2.0-alt2"), Verdict.MISMATCH),
            (dict(state="missing"), Verdict.MISSING),
            (dict(state="query_error"), Verdict.QUERY_ERROR),
        ):
            request = read_assessment(payload(self.request(observation)))
            self.assertEqual(request.expected_verdict(), result)
            out = io.BytesIO()
            write_verdict(out, request, result)
            self.assertEqual(out.getvalue(), json.dumps(result.value).encode() + b"\n")
            out = io.BytesIO()
            with self.assertRaises(ProtocolError):
                write_verdict(out, request, Verdict.MISSING if result != Verdict.MISSING else Verdict.MATCH)
            self.assertEqual(out.getvalue(), b"")

    @staticmethod
    def request(observation):
        return dict(package="bash", desired_version="1:2.0-alt1", observation=observation)

    def test_assessment_rejects_invalid_names_versions_and_observations(self):
        valid = self.request(dict(state="missing"))
        for changes in (dict(package="bad/name"), dict(package="é"), dict(desired_version=""),
                        dict(desired_version="2 "*2), dict(desired_version="1"*129),
                        dict(observation=dict(state="missing", version="1")),
                        dict(observation=dict(state="installed")),
                        dict(observation=dict(state="installed", version="1, 2")),
                        dict(observation=dict(state="query_error", detail="private")),
                        dict(observation=dict(state="disabled")), dict(schema="package_assess")):
            with self.subTest(changes=changes), self.assertRaises(ProtocolError):
                read_assessment(payload(dict(valid, **changes)))
        self.assertEqual(Observation("missing").state, "missing")

    def test_verdict_decoder_checks_shape_and_optional_expected_value(self):
        request = read_assessment(payload(self.request(dict(state="missing"))))
        self.assertIs(read_verdict(io.BytesIO(b'"missing"'), request), Verdict.MISSING)
        for wire in (b'"match"', b'"unknown"', b'{"verdict":"missing"}'):
            with self.assertRaises(ProtocolError):
                read_verdict(io.BytesIO(wire), request)

    def test_shared_conformance(self):
        vectors = Path(__file__).resolve().parent.parent / "conformance" / "vectors.json"
        if not vectors.is_file():
            self.skipTest("shared conformance vectors not in this source copy")
        codecs = {"ping": lambda wire: read_ping(wire, "probe"), "package_request": read_assessment, "verdict": read_verdict, "os_release": read_os_release}
        for case in json.loads(vectors.read_text(encoding="utf-8")):
            with self.subTest(name=case["name"]):
                codec = codecs[case["kind"]]
                wire = io.BytesIO(case["input"].encode("utf-8"))
                if not case["valid"]:
                    with self.assertRaises(ProtocolError):
                        codec(wire)
                    continue
                reply = codec(wire)
                if case["kind"] == "package_request":
                    self.assertEqual(reply.expected_verdict().value, case["verdict"])
                elif case["kind"] == "os_release":
                    out = io.BytesIO()
                    write_os_release(out, reply)
                    self.assertEqual(read_os_release(io.BytesIO(out.getvalue())), reply)
                elif case["kind"] == "verdict" and "verdict" in case:
                    self.assertEqual(reply.value, case["verdict"])
