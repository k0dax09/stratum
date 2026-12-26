#!/usr/bin/env bash
set -euo pipefail

case "${1:-}" in
  server|agent) role=$1 ;;
  *) printf 'Usage: %s server|agent [--standalone-agent]\n' "$0" >&2; exit 2 ;;
esac
target_name=stratum-core
if [[ $# == 2 && $role == agent && $2 == --standalone-agent ]]; then
  target_name=stratum-agent
elif [[ $# != 1 ]]; then
  printf 'Expected one service role (optional --standalone-agent only for agent)\n' >&2
  exit 2
fi

deploy=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
binary="${STRATUM_INSTALL_BINARY:-$deploy/$target_name}"
if [[ ! -f $binary || ! -x $binary ]]; then
  printf 'Missing executable: %s\n' "$binary" >&2
  exit 1
fi

# Verify that the optional service will inherit the stock sandbox settings;
# only its executable path is changed.
unit_template="$deploy/stratum-$role.service"
if [[ $target_name == stratum-agent ]] && [[ $(grep -Fxc 'ExecStart=/usr/local/bin/stratum-core agent-run' "$unit_template") != 1 ]]; then
  printf 'Invalid agent unit template\n' >&2
  exit 1
fi

root=${DESTDIR:-}
if [[ -n $root ]]; then
  if [[ $root != /* || ! -d $root || $(realpath -e -- "$root") != "$root" || $root == / ]]; then
    printf 'DESTDIR must be a canonical existing absolute staging directory outside /\n' >&2
    exit 2
  fi
  # A staging install must not escape through an existing symlink. This is
  # a preflight for a private, exclusively managed staging tree, not a
  # sandbox against a concurrent writer or pre-existing bind mounts.
  for relative in usr usr/local usr/local/bin etc etc/stratum etc/systemd etc/systemd/system var var/lib; do
    path="$root/$relative"
    if [[ -L $path || ( -e $path && ! -d $path ) ]]; then
      printf 'Unsafe staging directory: %s\n' "$relative" >&2
      exit 2
    fi
  done
  for relative in "etc/stratum/$role.env" "etc/systemd/system/stratum-$role.service" "usr/local/bin/$target_name" usr/local/bin/stratumctl; do
    path="$root/$relative"
    if [[ -L $path || ( -e $path && ! -f $path ) ]]; then
      printf 'Unsafe staging file: %s\n' "$relative" >&2
      exit 2
    fi
  done
fi

config="$root/etc/stratum/$role.env"
if [[ ! -e $config && ! -L $config ]]; then
  # Both roles may already have durable identity or task state. A missing
  # config is not a fresh install when either role has existing evidence.
  for prior in "$root/etc/systemd/system/stratum-$role.service" "$root/usr/lib/systemd/system/stratum-$role.service"; do
    if [[ -e $prior || -L $prior ]]; then
      printf 'Existing Stratum %s service has no configuration; supply its previous configuration explicitly.\n' "$role" >&2
      exit 1
    fi
  done
  state="$root/var/lib/stratum-$role"
  if [[ -L $state || ( -e $state && ! -d $state ) ]]; then
    printf 'Cannot safely inspect existing Stratum %s state without configuration.\n' "$role" >&2
    exit 1
  fi
  if [[ -d $state ]]; then
    if ! entry=$(find "$state" -mindepth 1 -maxdepth 1 -print -quit); then
      printf 'Cannot safely inspect existing Stratum %s state without configuration.\n' "$role" >&2
      exit 1
    fi
    if [[ -n $entry ]]; then
      printf 'Existing Stratum %s state has no configuration; restore the previous configuration or migrate explicitly.\n' "$role" >&2
      exit 1
    fi
  fi
fi

if [[ -z $root ]]; then
  if (( EUID != 0 )); then
    printf 'System installation requires root\n' >&2
    exit 1
  fi
  command -v systemctl >/dev/null
  unit_user="stratum-$role"
  if ! getent group "$unit_user" >/dev/null; then
    groupadd --system "$unit_user"
  fi
  if ! id -u "$unit_user" >/dev/null 2>&1; then
    useradd --system --gid "$unit_user" --no-create-home --home-dir "/var/lib/$unit_user" \
      --shell "$(command -v nologin)" "$unit_user"
  fi
  install -d -m 0700 -o "$unit_user" -g "$unit_user" "/var/lib/$unit_user"
fi

bin_dir="$root/usr/local/bin"
(umask 022; mkdir -p -- "$bin_dir" "$root/etc/systemd/system" "$root/etc/stratum")
temporary_binary=$(mktemp "$bin_dir/.$target_name.XXXXXXXX")
temporary_unit=
trap 'rm -f -- "$temporary_binary" "$temporary_unit"' EXIT
install -m 0755 "$binary" "$temporary_binary"
mv -Tf -- "$temporary_binary" "$bin_dir/$target_name"
if [[ $target_name == stratum-agent ]]; then
  temporary_unit=$(mktemp "$root/etc/systemd/system/.stratum-agent.XXXXXXXX")
  sed 's|^ExecStart=/usr/local/bin/stratum-core agent-run$|ExecStart=/usr/local/bin/stratum-agent agent-run|' "$unit_template" > "$temporary_unit"
  chmod 0644 "$temporary_unit"
  mv -Tf -- "$temporary_unit" "$root/etc/systemd/system/stratum-agent.service"
else
  install -m 0644 "$unit_template" "$root/etc/systemd/system/"
fi
if [[ $target_name == stratum-core && -x $deploy/stratumctl ]]; then
  install -m 0755 "$deploy/stratumctl" "$bin_dir/stratumctl"
fi

if [[ ! -e $config && ! -L $config ]]; then
  (umask 077; set -o noclobber; cat "$deploy/$role.env.example" > "$config")
fi

if [[ -z $root ]]; then
  systemctl daemon-reload
  printf 'Installed stratum-%s. Configure %s before starting the service.\n' "$role" "$config"
fi
