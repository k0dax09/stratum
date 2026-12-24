#!/usr/bin/env bash
# Build a local source bundle, not a Go proxy zip or a signed module release.
set -euo pipefail
sdk=$(cd -- "$(dirname -- "$(realpath -e -- "${BASH_SOURCE[0]}")")" && pwd -P)
if [[ $# != 1 || $1 != /* || ! -d $1 || $(realpath -e -- "$1") != "$1" || $1 == / ]]; then
  printf 'Usage: %s /absolute/private/output-directory (existing, canonical)\n' "$0" >&2
  exit 2
fi
out=$1
version=$(python3 - "$sdk/Cargo.toml" <<'PY'
import sys,tomllib
with open(sys.argv[1], 'rb') as file:
    print(tomllib.load(file)['package']['version'])
PY
)
epoch=${SOURCE_DATE_EPOCH:-0}
if [[ ! $version =~ ^[0-9]+\.[0-9]+\.[0-9]+([-+][A-Za-z0-9.-]+)?$ || ! $epoch =~ ^[0-9]{1,10}$ ]]; then
  printf 'Invalid SDK version or SOURCE_DATE_EPOCH\n' >&2
  exit 2
fi
name="stratum-go-sdk-$version"
archive="$name.tar.gz"
stage=$(mktemp -d)
temp=''
temp_sha=''
cleanup() {
  rm -rf -- "$stage"
  if [[ -n $temp ]]; then rm -f -- "$temp"; fi
  if [[ -n $temp_sha ]]; then rm -f -- "$temp_sha"; fi
}
trap cleanup EXIT
root="$stage/$name"
install -d -m 0755 "$root/go" "$root/conformance"
cmp "$sdk/LICENSE" "$sdk/go/LICENSE"
install -m 0644 "$sdk/LICENSE" "$root/LICENSE"
install -m 0644 "$sdk/go/go.mod" "$sdk/go/README.md" "$sdk/go/LICENSE" "$root/go/"
if [[ -f $sdk/go/go.sum ]]; then install -m 0644 "$sdk/go/go.sum" "$root/go/"; fi
# Preserve package subdirectories, never collect built executables or caches.
find "$sdk/go" -type d \( -name .git -o -name vendor \) -prune -o -type f -name '*.go' -print0 > "$stage/sources"
while IFS= read -r -d '' source; do
  relative=${source#"$sdk/go/"}
  install -d -m 0755 "$root/go/$(dirname -- "$relative")"
  install -m 0644 "$source" "$root/go/$relative"
done < "$stage/sources"
install -m 0644 "$sdk/conformance/"*.json "$root/conformance/"
temp=$(mktemp "$out/.$archive.XXXXXXXX")
temp_sha=$(mktemp "$out/.$archive.sha256.XXXXXXXX")
tar --format=gnu --sort=name --mtime="@$epoch" --owner=0 --group=0 --numeric-owner \
  -cf - -C "$stage" "$name" | gzip -n > "$temp"
sha=$(sha256sum < "$temp")
printf '%s  %s\n' "${sha%% *}" "$archive" > "$temp_sha"
chmod 0644 "$temp" "$temp_sha"
mv -Tf -- "$temp" "$out/$archive"
mv -Tf -- "$temp_sha" "$out/$archive.sha256"
printf 'Local source bundle: %s\n' "$out/$archive"
