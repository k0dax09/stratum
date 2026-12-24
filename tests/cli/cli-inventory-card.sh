#!/usr/bin/env bash
set -euo pipefail
repo=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)
work=$(mktemp -d "$repo/core/tests/.cli-inventory.XXXXXX")
trap 'rm -rf -- "$work"' EXIT
mkdir "$work/bin"
for cmd in bash env cat jq; do ln -s "$(command -v "$cmd")" "$work/bin/$cmd"; done
export STRATUM_CORE_URL=http://127.0.0.1:8092 STRATUM_CORE_TOKEN FIXTURE="$work/device.json"
printf -v STRATUM_CORE_TOKEN '%064d' 0
cat >"$work/bin/curl" <<'MOCK'
#!/usr/bin/env bash
set -euo pipefail
IFS= read -r header
[[ $header == "Authorization: Bearer $(printf '%064d' 0)" ]] || exit 98
if IFS= read -r extra; then exit 98; fi
case "${!#}" in
  */v1/devices/pc-01\?group=classroom) cat "$FIXTURE";;
  */v1/tasks\?group=classroom\&device=pc-01\&recent=true) printf '[]';;
  *) exit 99;;
esac
MOCK
chmod +x "$work/bin/curl"
card() { PATH="$work/bin" "$repo/core/bin/stratumctl" device classroom pc-01; }
cat >"$FIXTURE" <<'JSON'
{"id":"pc-01","group":"classroom","last_seen_at":null,"last_inventory":{"distribution":"ALT","version":"p11","block_devices":[{"name":"sda","size_bytes":1073741824,"rotational":true,"removable":false}],"network_interfaces":[{"name":"eth0","state":"up"}],"usb_devices":[{"vendor_id":"1234","product_id":"abcd","product":"Phone\u001b[2J\nFAKE\u009b"}]}}
JSON
result=$(card)
for term in 'sda: 1 ГиБ, HDD' 'eth0: up' '1234:abcd' 'Phone\u001b[2J\nFAKE'; do grep -Fq "$term" <<<"$result"; done
[[ $result != *$'\033'* && $result != *$'\nFAKE'* && $result != *$'\302\233'* ]]
printf '%s' '{"id":"pc-01","group":"classroom","last_inventory":{"distribution":"ALT","version":"p11","network_interfaces":[]}}' >"$FIXTURE"
result=$(card)
grep -Fq 'Блочные устройства: нет данных в отчёте' <<<"$result"
grep -Fq 'Сетевые интерфейсы: нет устройств' <<<"$result"
grep -Fq 'Устройства USB: нет данных в отчёте' <<<"$result"
printf '%s' '{"id":"pc-01","group":"classroom","last_known_os":"ALT p11"}' >"$FIXTURE"
grep -Fq 'Дистрибутив и версия: ALT p11' <<<"$(card)"
printf '%s\n' 'PASS: inventory card, old and empty reports, terminal control escaping (fixture API)'
