# Stratum Python module codecs

Python 3.7+, standard library only. Import `stratum_module_sdk` from this
directory (or vendor that package into your local module tooling). No
package install or network access is needed. Run tests here with:

```sh
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest -v
```

Use binary stdin/stdout. Choose the request codec for the schema named in
your module manifest; there is no negotiation. For a package assessment:

```python
import sys
from stratum_module_sdk import read_assessment, write_verdict

request = read_assessment(sys.stdin.buffer)
write_verdict(sys.stdout.buffer, request)
```

For ping, use `read_ping(stream, expected_id="your-module")` and
`write_pong` in the same pattern. A package
assessment returns only the observed relation to the desired exact RPM
version: `match`, `mismatch`, `missing`, or `query_error`. It neither
queries RPM itself nor installs anything. Errors in the wire message
raise ProtocolError; they do not become a normal verdict. Input and
output are limited to 512 bytes including framing whitespace/newline.

This is a codec package, not a standalone sandbox executable: ordinary
Python scripts still need a Python interpreter and are not directly
runnable in Stratum's current executable-only sandbox. There is no
fleet client, enrolment, or remote execution API here.
