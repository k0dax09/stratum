#!/usr/bin/env bash
# Explicitly prepare a packaged instance. Does not start any services.
set -euo pipefail
umask 077
case "${1:-}" in
  server|agent) role=$1;;
  *) printf 'Usage: %s server|agent\n' "$0" >&2; exit 2;;
esac
[[ $# == 1 && $EUID == 0 ]] || { echo 'Prepare requires an explicit role and root' >&2; exit 2; }
config="/etc/stratum/$role.env"
state="/var/lib/stratum-$role"
if [[ -L /etc/stratum || -L $config || -L $state ]]; then
  echo 'Refusing to prepare an unexpected symlink; inspect existing configuration.' >&2; exit 1
fi
if [[ -e $config ]]; then
  echo 'Existing Stratum configuration retained; no files changed.'
  exit 0
fi
if [[ -d $state ]] && [[ -n $(find "$state" -mindepth 1 -maxdepth 1 -print -quit) ]]; then
  echo 'Existing state without configuration; restore configuration or migrate explicitly.' >&2; exit 1
fi
systemd-sysusers /usr/lib/sysusers.d/stratum.conf
install -d -m 0700 -o "stratum-$role" -g "stratum-$role" "$state"
if [[ ! -d /etc/stratum ]]; then install -d -m 0755 /etc/stratum; fi
(set -o noclobber; cat "/usr/share/stratum/$role.env.example" >"$config")
printf 'Prepared %s without starting services. Review %s.\n' "$role" "$config"
