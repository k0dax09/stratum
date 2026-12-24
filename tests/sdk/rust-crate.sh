#!/usr/bin/env bash
# Local crate packaging/verification only; publish=false must remain set.
set -euo pipefail
[[ $# == 1 ]] || { echo 'usage: rust-sdk-crate.sh /absolute/repo' >&2; exit 2; }
repo=$(realpath -e -- "$1")
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
manifest="$repo/core/Cargo.toml"
target=${CARGO_TARGET_DIR:-$repo/core/target}
version=$(python - "$repo/sdk/Cargo.toml" <<'PY'
import sys,tomllib
with open(sys.argv[1],'rb') as f: package=tomllib.load(f)['package']
assert package['publish'] is False and package['license']=='Apache-2.0'
print(package['version'])
PY
)
cargo package --manifest-path "$manifest" -p stratum-module-sdk --offline --locked --allow-dirty --list > "$work/list"
python - "$work/list" <<'PY'
import pathlib,sys
names=set(pathlib.Path(sys.argv[1]).read_text().splitlines())
required={'Cargo.toml','LICENSE','src/lib.rs','src/package_assess.rs','src/read_report.rs','conformance/vectors.json','conformance/read-report-vectors.json','tests/conformance.rs','tests/read_report_conformance.rs','examples/probe.rs','examples/package_assess.rs','examples/read_report.rs','rust/README.md'}
allowed={'Cargo.toml','Cargo.toml.orig','Cargo.lock','.cargo_vcs_info.json','LICENSE','rust/README.md','python/LICENSE','go/LICENSE'}|{n for n in names if n.startswith(('src/','tests/','conformance/')) or (n.startswith('examples/') and n.endswith('.rs'))}
assert names<=allowed,f'unrelated crate content: {names-allowed}'
assert required<=names, f'missing Rust crate content: {required-names}'
print('PASS: Rust-only crate inventory, shared wire vectors included')
PY
cargo package --manifest-path "$manifest" --target-dir "$target" -p stratum-module-sdk --offline --locked --allow-dirty
crate="$target/package/stratum-module-sdk-$version.crate"
test -f "$crate"
tar -xzf "$crate" -C "$work"
source="$work/stratum-module-sdk-$version"
cmp "$repo/sdk/LICENSE" "$source/LICENSE"
# Cargo may include nested license files automatically; no other language source.
for relative in python/LICENSE go/LICENSE; do
  if [[ -f $source/$relative ]]; then cmp "$source/LICENSE" "$source/$relative"; fi
done
python - "$source/Cargo.toml" <<'PY'
import sys,tomllib
with open(sys.argv[1],'rb') as f: package=tomllib.load(f)['package']
assert package['publish'] is False and package['license']=='Apache-2.0'
PY
cargo test --offline --locked --manifest-path "$source/Cargo.toml" --target-dir "$target"
sha256sum "$crate"
printf 'PASS: extracted Rust crate builds and tests offline without publication\n'
