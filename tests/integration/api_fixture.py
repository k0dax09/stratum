"""Private local TLS and generated API validation helpers for test fixtures."""
import json
import ssl
import subprocess
import urllib.error
import urllib.request


def tls_fixture(work):
    commands = [
        ["req", "-x509", "-newkey", "rsa:2048", "-nodes",
         "-keyout", "ca.key", "-out", "ca.pem", "-days", "1",
         "-subj", "/CN=Disposable admin API CA",
         "-addext", "basicConstraints=critical,CA:TRUE",
         "-addext", "keyUsage=critical,keyCertSign"],
        ["req", "-new", "-newkey", "rsa:2048", "-nodes",
         "-keyout", "server.key", "-out", "server.csr",
         "-subj", "/CN=localhost", "-addext", "subjectAltName=IP:127.0.0.1"],
        ["x509", "-req", "-in", "server.csr", "-CA", "ca.pem",
         "-CAkey", "ca.key", "-CAcreateserial", "-days", "1",
         "-copy_extensions", "copy", "-out", "server.pem"],
    ]
    for command in commands:
        subprocess.run(["openssl", *command], cwd=work, check=True,
                       capture_output=True, timeout=10)


def resolve(node, document):
    if "$ref" not in node:
        return node
    target = document
    for part in node["$ref"][2:].split("/"):
        target = target[part]
    return target


def validate(value, schema, document):
    from jsonschema import Draft202012Validator
    Draft202012Validator({"$schema": "https://json-schema.org/draft/2020-12/schema",
                          **schema, "components": document["components"]}).validate(value)


class ContractClient:
    def __init__(self, url, cafile, admin, document):
        self.url = url
        self.admin = admin
        self.document = document
        self.opener = urllib.request.build_opener(
            urllib.request.ProxyHandler({}),
            urllib.request.HTTPSHandler(context=ssl.create_default_context(cafile=cafile)))
        self.covered = set()

    def exchange(self, method, path, status, *, token=None, body=None, key=None, extra_headers=None):
        headers = {"Authorization": "Bearer " + (token or self.admin),
                   "Content-Type": "application/json"}
        if key:
            headers["Idempotency-Key"] = key
        if extra_headers:
            headers.update(extra_headers)
        request = urllib.request.Request(self.url + path, method=method,
                                         data=None if body is None else json.dumps(body).encode(),
                                         headers=headers)
        try:
            reply = self.opener.open(request, timeout=5)
        except urllib.error.HTTPError as error:
            reply = error
        with reply:
            assert reply.code == status, (method, path, reply.code, status)
            data = reply.read()
            media = reply.headers.get_content_type()
            if not data:
                value = None
            elif media == "application/json":
                value = json.loads(data)
            elif media == "application/octet-stream":
                value = data
            else:
                value = data.decode()
            return reply.headers, media, value

    def request(self, method, route, status, *, path=None, token=None, body=None, key=None, extra_headers=None):
        operation = self.document["paths"][route][method.lower()]
        if body is not None and status < 400:
            validate(body, operation["requestBody"]["content"]["application/json"]["schema"], self.document)
        headers, media, value = self.exchange(method, path or route, status,
                                               token=token, body=body, key=key, extra_headers=extra_headers)
        contract = resolve(operation["responses"][str(status)], self.document)
        for name, header in contract.get("headers", {}).items():
            validate(headers[name], header["schema"], self.document)
        if value is None:
            assert "content" not in contract, (method, route, status)
        else:
            assert media in contract["content"], (method, route, media)
            validate(value, contract["content"][media]["schema"], self.document)
        self.covered.add((method.lower(), route))
        return value
