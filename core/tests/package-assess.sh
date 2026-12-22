#!/usr/bin/env bash
set -euo pipefail
(( EUID != 0 && UID != 0 ))
repo=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd -P)
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
export STRATUM_CORE_BIN="${STRATUM_CORE_TEST_BINARY:-"$repo/core/target/debug/stratum-core"}"
export STRATUM_MODULE_DIR="$work" STRATUM_TRUSTED_MODULES=package-assess
export STRATUM_CORE_PACKAGE_GRANT=package.read
ctl="$repo/core/bin/stratumctl"
mkdir "$work/package-assess"
install -m 755 "$1/package_assess" "$work/package-assess/module"
install -m 644 "$1/manifest.json" "$work/package-assess/manifest.json"
version=$(LC_ALL=C /usr/bin/rpm -q --queryformat '%{EVR}\n' -- bash)
[[ -n $version && $version != *$'\n'* && $version != 0-stratum-test ]]
absent=stratum-b2-package-never-installed
rc=0
rpm_reply=$(LC_ALL=C /usr/bin/rpm -q --queryformat '%{EVR}\n' -- "$absent" 2>&1) || rc=$?
[[ $rc == 1 && $rpm_reply == "package $absent is not installed" ]]
[[ $("$ctl" module-package-assess package-assess bash "$version") == '"match"' ]]
printf 'PASS: real ALT RPM bash=%s => match\n' "$version"
[[ $("$ctl" module-package-assess package-assess bash 0-stratum-test) == '"mismatch"' ]]
echo 'PASS: real ALT RPM wrong desired version => mismatch'
[[ $("$ctl" module-package-assess package-assess "$absent" 1-alt1) == '"missing"' ]]
echo 'PASS: real ALT RPM absent package => missing'
if STRATUM_CORE_PACKAGE_GRANT= "$ctl" module-package-assess package-assess bash "$version" 2>/dev/null; then
  exit 1
fi
if STRATUM_TRUSTED_MODULES= "$ctl" module-package-assess package-assess bash "$version" 2>/dev/null; then
  exit 1
fi
echo 'PASS: local grant and trusted module list enforced'
