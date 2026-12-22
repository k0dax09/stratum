# Sourced by cli.sh only for --alt-p11-packages, before starting its test server.
alt_package_preflight() {
  (( EUID != 0 && UID != 0 )) || { echo 'Run as an unprivileged ALT p11 user' >&2; return 1; }
  if ! grep -Eq '^ID="?alt(linux)?"?$' /etc/os-release ||
     ! grep -Eq '^VERSION_ID="?(11([.][0-9]+)*|p11)"?$' /etc/os-release; then
    echo 'ALT p11 required; no ALT package verification was run' >&2
    return 77
  fi
  present=bash
  absent=stratum-a1-package-never-installed
  # A nonzero exit on its own is not evidence of absence.
  expected_rpm=$(LC_ALL=C /usr/bin/rpm -q --queryformat '%{NAME}\t%{EVR}\n' -- "$present" 2>&1)
  [[ "$expected_rpm" == "$present"$'\t'?* && "$expected_rpm" != *$'\n'* ]]
  expected_version=${expected_rpm#*$'\t'}
  local missing rc=0
  missing=$(LC_ALL=C /usr/bin/rpm -q -- "$absent" 2>&1) || rc=$?
  [[ $rc == 1 && "$missing" == "package $absent is not installed" ]]
}

alt_package_scenario() {
  export STRATUM_CORE_PACKAGE_GRANT=package.read
  local first replay rows queued version_row absent_row
  local device id1 id2
  "$ctl" packages-set classroom "$present" "$absent"
  first=$("$ctl" packages-check classroom a1-alt-p11)
  [[ $first =~ ^Batch\ [0-9]+\ accepted[.]\ Tasks:\ ([0-9]+),\ ([0-9]+)$ ]]
  id1=${BASH_REMATCH[1]}
  id2=${BASH_REMATCH[2]}
  [[ $id1 != "$id2" ]]
  printf '%s\n' "$first"

  # pc-02 is enrolled but has not polled. Both agents have distinct databases and IDs.
  run_device pc-01
  rows=$("$ctl" package-results classroom | sed -E 's/ {2,}/\t/g')
  printf '%s\n' "$rows"
  queued=$(printf '%s\tpc-02\tpackage_list_check\tqueued\t-\tожидание\t-' "$id2")
  grep -Fx -- "$queued" <<<"$rows"
  grep -Fqx -- "$(printf '%s\tpc-01\tpackage_list_check\tapplied\t%s\tустановлен\t%s' \
      "$id1" "$present" "$expected_version")" <<<"$rows"

  run_device pc-02
  rows=$("$ctl" package-results classroom | sed -E 's/ {2,}/\t/g')
  [[ $(wc -l <<<"$rows") == 5 ]] # header plus exactly one pair per agent
  for device in "pc-01:$id1" "pc-02:$id2"; do
    local id=${device#*:} name=${device%:*}
    version_row=$(printf '%s\t%s\tpackage_list_check\tapplied\t%s\tустановлен\t%s' \
      "$id" "$name" "$present" "$expected_version")
    absent_row=$(printf '%s\t%s\tpackage_list_check\tapplied\t%s\tне установлен\t-' \
      "$id" "$name" "$absent")
    grep -Fqx -- "$version_row" <<<"$rows"
    grep -Fqx -- "$absent_row" <<<"$rows"
  done
  printf '%s\n' "$rows"

  replay=$("$ctl" packages-check classroom a1-alt-p11)
  [[ $replay == "$first" ]]
  run_device pc-01
  run_device pc-02
  [[ $("$ctl" package-results classroom | sed -E 's/ {2,}/\t/g') == "$rows" ]]
  printf 'PASS: ALT p11 RPM EVR=%s, absence confirmed, offline delivery and stable replay.\n' "$expected_version"
}

# No pulls, shared host networking, or in-container installs. Each execution
# gets a fresh container plus one private agent state directory.
alt_podman() {
  local store=$STRATUM_ALT_PODMAN_STORE
  TMPDIR="$store/tmp" XDG_RUNTIME_DIR="$store/xdg" XDG_CONFIG_HOME="$store/cfg" \
    podman --root "$store/root" --runroot "$store/run" --storage-driver=vfs "$@"
}

alt_rootless() {
  alt_podman run --rm --pull=never --userns=keep-id --user "$(id -u):$(id -g)" \
    --cap-drop=all --security-opt=no-new-privileges "$@"
}

alt_container_preflight() {
  (( EUID != 0 && UID != 0 )) || return 1
  [[ $STRATUM_ALT_PODMAN_STORE == "$repo"/core/target/* ]]
  alt_container_mode=1
  present=bash
  absent=stratum-a1-package-never-installed
  expected_version=$(alt_rootless --network=none -i docker.io/library/alt:p11 bash -s <<'GUEST'
set -eu
grep -Eq '^ID="?altlinux"?$' /etc/os-release
grep -Eq '^ALT_BRANCH_ID="?p11"?$' /etc/os-release
[[ $(id -u) != 0 ]]
export LC_ALL=C
version=$(/usr/bin/rpm -q --queryformat '%{NAME}\t%{EVR}\n' -- bash 2>&1)
[[ "$version" == "bash"$'\t'?* && "$version" != *$'\n'* ]]
missing=$(/usr/bin/rpm -q -- stratum-a1-package-never-installed 2>&1) && exit 1
[[ $? == 1 && "$missing" == 'package stratum-a1-package-never-installed is not installed' ]]
printf '%s\n' "${version#*$'\t'}"
GUEST
)
}

alt_agent() {
  local device=$1 cmd=$2
  alt_rootless --network=pasta:--map-host-loopback,169.254.1.2 -i \
    -v "$STRATUM_CORE_BIN:/opt/stratum-core:ro" \
    -v "$STRATUM_CORE_CA_CERT:/opt/stratum-ca.pem:ro" \
    -v "$work/$device:/opt/state:rw" \
    -e "STRATUM_CORE_URL=https://169.254.1.2:$port" \
    -e STRATUM_CORE_CA_CERT=/opt/stratum-ca.pem \
    -e STRATUM_CORE_AGENT_DB=/opt/state/agent.sqlite \
    -e STRATUM_CORE_PACKAGE_GRANT=package.read \
    docker.io/library/alt:p11 /opt/stratum-core "$cmd"
}
