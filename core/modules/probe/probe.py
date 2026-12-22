"""Standalone protocol fixture. No agent or system access required."""
import json
import sys

data = sys.stdin.buffer.read(513)
expected = {"id": "probe", "protocol": 1, "schema": "ping", "payload": "ping"}
if len(data) > 512:
    sys.exit("oversized request")
request = json.loads(data.decode("utf-8"))
if request != expected or type(request["protocol"]) is not int:
    sys.exit("unexpected request")
print(json.dumps(dict(expected, payload="pong"), separators=(",", ":")))
