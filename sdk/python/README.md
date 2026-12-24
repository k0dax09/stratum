# Stratum Python module codecs

Python 3.7+, standard library only. Import `stratum_module_sdk` from this
directory (or vendor that package into your local module tooling). No
package install or network access is needed. Run tests here with:

```sh
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest -v
```

The same codec can also be built as a local universal wheel, without
publishing or installing anything from a registry. Build tools are separate
from the Python 3.7+ runtime; use a modern Python with the versions listed in
`build-requirements.txt` already available in a build environment. From this
directory:

```sh
SOURCE_DATE_EPOCH=1700000000 python -m pip wheel --no-index --no-deps --no-build-isolation --wheel-dir /absolute/private/dist .
python -m pip install --no-index --no-deps /absolute/private/dist/stratum_module_sdk-0.1.0-py3-none-any.whl
```

Install only into your chosen development virtual environment. The wheel is
Apache-2.0 and declares no runtime dependencies. No registry release is
required; vendoring is still supported. Installing the SDK in a development
environment does not install a managed module on an agent.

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
Python scripts still need an explicitly supported Python runtime and
cannot run as static ELF modules. There is no
fleet client, enrolment, or remote execution API here.

Legacy OS metadata is separate: `read_os_release` / `write_os_release`.
Build a self-contained signed-script candidate with the common
`build_script.py` and `pack_release.py` described in the
[shared SDK guide](../README.md). Signing a script does not make it a native
ELF and does not enable a Python runtime on the agent.
