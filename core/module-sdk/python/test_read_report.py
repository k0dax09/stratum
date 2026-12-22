import io
import json
import unittest
from stratum_module_sdk import read_report_request, read_report_response, write_report, ProtocolError

class ReadReportTests(unittest.TestCase):
    def test_require_exact_observations_and_bounded_result(self):
        request = {"id":"report", "protocol":1, "schema":"read_report", "inventory":None,
                   "os_release":{"id":"altlinux", "version_id":None}, "packages":[]}
        raw = json.dumps(request).encode()
        parsed = read_report_request(io.BytesIO(raw), "report")
        self.assertEqual(parsed, request)
        for bad in (raw.replace(b'"version_id": null', b'"extra": null'),
                    raw.replace(b'"protocol": 1', b'"protocol": 1.0'),
                    raw.replace(b'"id": "report"', b'"id": "report", "id": "report"')):
            with self.assertRaises(ProtocolError): read_report_request(io.BytesIO(bad), "report")
        output = io.BytesIO()
        write_report(output, parsed, "ok", "OK", [{"name":"packages", "value":2}])
        self.assertEqual(read_report_response(io.BytesIO(output.getvalue()), "report")["metrics"][0]["value"], 2)
        for metrics, labels in (([{"name":"x","value":True}], []),
                                ([{"name":"x","value":2**63}], []),
                                ([{"name":"x","value":1}], [{"name":"x","value":"y"}])):
            with self.assertRaises(ProtocolError): write_report(io.BytesIO(), parsed, "ok", "OK", metrics, labels)

    def test_shared_vectors(self):
        from pathlib import Path
        cases = json.loads((Path(__file__).resolve().parent.parent / 'conformance/read-report-vectors.json').read_text())
        for c in cases:
            with self.subTest(name=c['name']):
                read = read_report_request if c['kind'] == 'request' else read_report_response
                if c['valid']:
                    read(io.BytesIO(c['input'].encode()), 'report')
                else:
                    with self.assertRaises(ProtocolError): read(io.BytesIO(c['input'].encode()), 'report')
