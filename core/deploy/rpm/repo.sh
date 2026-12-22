#!/usr/bin/env bash
# Assemble a portable APT-RPM directory repository on ALT p11.
set -euo pipefail
umask 022
export LC_ALL=C

if (( $# < 2 )); then
  printf 'Usage: %s REPO_DIR STRATUM.rpm [STRATUM.rpm ...]\n' "$0" >&2
  exit 2
fi
repo=$1
shift
if ! grep -Eq '^ALT_BRANCH_ID="?p11"?$' /etc/os-release; then
  printf 'Run this on ALT p11 to check packages with its native RPM implementation.\n' >&2
  exit 1
fi

mkdir -- "$repo"
trap 'rm -r -- "$repo"' EXIT
packages="$repo/x86_64/RPMS.classic"
mkdir -p -- "$packages"
for input in "$@"; do
  [[ -f $input ]]
  name=$(rpm -qp --queryformat '%{NAME}-%{VERSION}-%{RELEASE}.%{ARCH}.rpm' -- "$input")
  if [[ ! $name =~ ^stratum-[0-9]+\.[0-9]+\.[0-9]+-alt[1-9][0-9]*\.x86_64\.rpm$ || -e $packages/$name ]]; then
    printf 'Unexpected or duplicate RPM: %s\n' "$input" >&2
    exit 1
  fi
  install -m 0644 -- "$input" "$packages/$name"
  rpm -K -- "$packages/$name"
done
(
  cd -- "$repo"
  sha256sum x86_64/RPMS.classic/*.rpm > SHA256SUMS
)
trap - EXIT
printf 'Local APT-RPM repository: %s\n' "$(realpath -- "$repo")"
