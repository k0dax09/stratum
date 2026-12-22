#!/usr/bin/env bash
# Rootless assembly from a checksum-verified ALT p11 release archive.
set -euo pipefail
umask 077

if (( $# < 1 || $# > 2 )); then
  printf 'Usage: %s ALT_RELEASE_ARCHIVE [altN]\n' "$0" >&2
  exit 2
fi
here=$(cd -- "$(dirname -- "$(realpath -e -- "${BASH_SOURCE[0]}")")" && pwd -P)
target=$(realpath -e "$here/../../core/target")
archive=$(realpath -e -- "$1")
release=${2:-alt1}
if [[ $EUID == 0 || $(uname -m) != x86_64 ||
      $archive != "$target/"*/stratum-linux-x86_64.tar.gz || ! $release =~ ^alt[1-9][0-9]*$ ]] ||
   ! grep -Eq '^ALT_BRANCH_ID="?p11"?$' /etc/os-release; then
  printf 'Run as a non-root user on ALT p11 x86_64 with the release archive under core/target.\n' >&2
  exit 2
fi
command -v rpmbuild >/dev/null || { echo 'Install the ALT p11 rpm-build package.' >&2; exit 1; }
(cd -- "$(dirname "$archive")"; sha256sum -c --strict "$(basename "$archive").sha256")

work=$(mktemp -d "$target/alt-p11-rpm.XXXXXX")
mkdir -p "$work"/{tmp,BUILD,BUILDROOT,RPMS,SOURCES,SPECS,SRPMS}
install -m 0644 "$archive" "$here/stratum-prepare.sh" "$here/stratum.sysusers" "$work/SOURCES/"
install -m 0644 "$here/stratum.spec" "$work/SPECS/"
LC_ALL=C rpmbuild -bb \
  --define "_topdir $work" --define "_tmppath $work/tmp" \
  --define "_buildhost stratum-alt-p11-packager" --define "stratum_release $release" \
  "$work/SPECS/stratum.spec"

shopt -s nullglob
packages=("$work"/RPMS/x86_64/stratum-*-"$release".x86_64.rpm)
(( ${#packages[@]} == 1 ))
rpm_path=${packages[0]}
rpm -K "$rpm_path"
(cd -- "$(dirname "$rpm_path")"; sha256sum "$(basename "$rpm_path")" >"$(basename "$rpm_path").sha256")
printf 'Local unsigned ALT p11 RPM: %s\n' "$rpm_path"
