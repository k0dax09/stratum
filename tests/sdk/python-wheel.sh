#!/usr/bin/env bash
# Local wheel build/install only; no registry and no runtime dependencies.
set -euo pipefail
[[ $# == 1 ]] || { echo 'usage: python-sdk-wheel.sh /absolute/sdk' >&2; exit 2; }
sdk=$(realpath -e -- "$1")
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
mkdir -p "$work/source" "$work/wheels" "$work/verify/python" "$work/verify/conformance"
cp -a "$sdk/python/." "$work/source/"
cp "$sdk/python/test_protocol.py" "$sdk/python/test_read_report.py" "$work/verify/python/"
cp "$sdk/conformance/"*.json "$work/verify/conformance/"
export PIP_DISABLE_PIP_VERSION_CHECK=1 PIP_NO_INDEX=1 PIP_NO_CACHE_DIR=1 PYTHONNOUSERSITE=1 PYTHONDONTWRITEBYTECODE=1 SOURCE_DATE_EPOCH=1700000000
unset PYTHONPATH
python -m pip wheel --no-deps --no-build-isolation --no-index --wheel-dir "$work/wheels" "$work/source"
shopt -s nullglob
wheels=("$work/wheels/"*.whl)
[[ ${#wheels[@]} == 1 ]]
wheel=${wheels[0]}
mkdir "$work/second-wheels"
python -m pip wheel --no-deps --no-build-isolation --no-index --wheel-dir "$work/second-wheels" "$work/source"
cmp "$wheel" "$work/second-wheels/$(basename "$wheel")"
python - "$wheel" "$sdk" <<'PY'
import email.parser, pathlib, sys, tomllib, zipfile
wheel,sdk=pathlib.Path(sys.argv[1]),pathlib.Path(sys.argv[2])
version=tomllib.loads((sdk/'Cargo.toml').read_text())['package']['version']
assert wheel.name==f'stratum_module_sdk-{version}-py3-none-any.whl',wheel.name
with zipfile.ZipFile(wheel) as z:
    names=z.namelist()
    prefix=f'stratum_module_sdk-{version}.dist-info/'
    metadata=email.parser.BytesParser().parsebytes(z.read(prefix+'METADATA'))
    assert metadata['Name']=='stratum-module-sdk' and metadata['Version']==version
    assert metadata['License-Expression']=='Apache-2.0'
    assert metadata['Requires-Python']=='>=3.7'
    assert not metadata.get_all('Requires-Dist'),metadata.get_all('Requires-Dist')
    assert z.read(prefix+'licenses/LICENSE')==(sdk/'LICENSE').read_bytes()
    assert 'stratum_module_sdk/__init__.py' in names
    assert all(n.startswith('stratum_module_sdk/') or n.startswith(prefix) for n in names),names
    assert not any('/__pycache__/' in n or n.endswith('.pyc') for n in names),names
print('PASS: universal wheel, matching SDK version/Apache license, no runtime dependencies or unrelated files')
PY
python -m venv "$work/venv"
"$work/venv/bin/python" -m pip install --no-index --no-deps "$wheel"
(
  cd "$work/verify/python"
  "$work/venv/bin/python" -c 'import pathlib,sys,stratum_module_sdk; assert pathlib.Path(stratum_module_sdk.__file__).resolve().is_relative_to(pathlib.Path(sys.prefix).resolve())'
  "$work/venv/bin/python" -m unittest -v test_protocol test_read_report
)
printf 'PASS: installed wheel satisfies actual shared protocol vectors without source or network\n'
