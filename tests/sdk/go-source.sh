#!/usr/bin/env bash
# Local source distribution, not a Go proxy zip or a published module.
set -euo pipefail
[[ $# == 1 ]] || { echo 'usage: go-sdk-source.sh /absolute/sdk' >&2; exit 2; }
sdk=$(realpath -e -- "$1")
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
work=$(realpath -e -- "$work")
mkdir "$work/first" "$work/second" "$work/extract" "$work/client"
version=$(python3 - "$sdk/Cargo.toml" <<'PY'
import sys,tomllib
with open(sys.argv[1],'rb') as f:print(tomllib.load(f)['package']['version'])
PY
)
export SOURCE_DATE_EPOCH=1700000000 GOTOOLCHAIN=local GOPROXY=off GOSUMDB=off CGO_ENABLED=0 GOFLAGS=-buildvcs=false
(umask 077; bash "$sdk/package-go.sh" "$work/first")
(umask 022; bash "$sdk/package-go.sh" "$work/second")
archive="stratum-go-sdk-$version.tar.gz"
cmp "$work/first/$archive" "$work/second/$archive"
(cd "$work/first"; sha256sum -c "$archive.sha256")
ln -s "$work/first" "$work/alias"
if bash "$sdk/package-go.sh" "$work/alias"; then echo 'FAIL: noncanonical output accepted' >&2; exit 1; fi
if SOURCE_DATE_EPOCH=invalid bash "$sdk/package-go.sh" "$work/first"; then echo 'FAIL: invalid epoch accepted' >&2; exit 1; fi
cmp "$work/first/$archive" "$work/second/$archive"
(cd "$work/first"; sha256sum -c "$archive.sha256")
python3 - "$work/first/$archive" "$version" <<'PY'
import pathlib,sys,tarfile
prefix='stratum-go-sdk-'+sys.argv[2]+'/'
with tarfile.open(sys.argv[1]) as archive:
  files=[m for m in archive.getmembers() if m.isfile()]
  names={m.name.removeprefix(prefix) for m in files}
  required={'LICENSE','go/LICENSE','go/go.mod','go/README.md','go/sdk.go','go/read_report.go','go/sdk_test.go','go/read_report_test.go','go/cmd/probe/main.go','go/cmd/package-assess/main.go','go/cmd/read-report/main.go','conformance/vectors.json','conformance/read-report-vectors.json'}
  assert required<=names,required-names
  assert all(n.startswith('go/') and (n.endswith('.go') or n in {'go/LICENSE','go/README.md','go/go.mod','go/go.sum'}) or n in {'LICENSE','conformance/vectors.json','conformance/read-report-vectors.json'} for n in names),names
  assert all(m.mtime==1700000000 and m.uid==0 and m.gid==0 and m.mode==0o644 for m in files)
print('PASS: deterministic Go source archive, no unrelated artifacts')
PY
tar -xzf "$work/first/$archive" -C "$work/extract"
root="$work/extract/stratum-go-sdk-$version"
cmp "$sdk/LICENSE" "$root/LICENSE"; cmp "$root/LICENSE" "$root/go/LICENSE"
(
  cd "$root/go"
  go test ./...
  go vet ./...
  test "$(go list -m all)" = 'stratum.local/module-sdk'
  go build -trimpath -o "$work/probe" ./cmd/probe
)
request='{"id":"probe","protocol":1,"schema":"ping","payload":"ping"}'
expected='{"id":"probe","protocol":1,"schema":"ping","payload":"pong"}'
test "$(printf '%s' "$request" | "$work/probe")" = "$expected"
cat > "$work/client/go.mod" <<MOD
module example.local/check

go 1.20

require stratum.local/module-sdk v0.0.0
replace stratum.local/module-sdk => $root/go
MOD
cat > "$work/client/main.go" <<'GO'
package main
import (
 "fmt"
 stratum "stratum.local/module-sdk"
)
func main() { fmt.Print(stratum.MessageLimit) }
GO
(cd "$work/client"; test "$(go run .)" = 512)
sha256sum "$work/first/$archive"
printf 'PASS: extracted Go SDK tests, vet, standalone probe and independent local client without a network\n'
